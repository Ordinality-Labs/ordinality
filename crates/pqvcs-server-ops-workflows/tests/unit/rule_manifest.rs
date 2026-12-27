use pqvcs_server_foundation::rec_codec::{RecordError, RecordErrorKind};

use pqvcs_server_ops_workflows::rule_manifest::{
    RuleManifest, RuleTier, MAX_ID_BYTES, MAX_OVERLAP_BYTES, TAG,
};
use pqvcs_wire_test_support::rec_codec::{self as e, Parts};

// Feature: m4-server-core, Property AT-13/AT-C11: rulemanifest/v1 positive and single-field negatives

fn rule(id: &[u8], tier: u64, fill: u8) -> Vec<u8> {
    [e::b(id), e::u(tier), e::k(fill)].concat()
}

fn rule_with_digest_width(id: &[u8], tier: u64, width: usize) -> Vec<u8> {
    let digest = vec![0x52; width];
    [e::b(id), e::u(tier), e::b(&digest)].concat()
}

fn list_count(count: u32, items: &[Vec<u8>]) -> Vec<u8> {
    [count.to_be_bytes().to_vec(), items.concat()].concat()
}

fn parts() -> Parts {
    Parts(vec![
        ("tag", TAG.to_vec()),
        ("engineID", e::b(b"engine-1")),
        ("engineDigest", e::k(0x41)),
        ("overlapBytes", e::u(MAX_OVERLAP_BYTES)),
        (
            "rules",
            e::list(&[rule(b"rule-a", 1, 0x51), rule(b"rule-b", 2, 0x52)]),
        ),
    ])
}

fn fail(kind: RecordErrorKind, offset: usize) -> Result<RuleManifest, RecordError> {
    Err(RecordError::new(kind, offset))
}

fn dec(p: &Parts) -> Result<RuleManifest, RecordError> {
    RuleManifest::decode(&p.bytes())
}

fn first_item_at(p: &Parts) -> usize {
    p.at("rules") + 4
}

fn second_item_at(p: &Parts) -> usize {
    first_item_at(p) + rule(b"rule-a", 1, 0x51).len()
}

fn tier_last_at(item_at: usize, id_len: usize) -> usize {
    item_at + 4 + id_len + 7
}

fn digest_prefix_at(item_at: usize, id_len: usize) -> usize {
    item_at + 4 + id_len + 8
}

#[test]
fn positive_cases_roundtrip() {
    let p = parts();
    assert_eq!(TAG.len(), 22);
    let manifest = dec(&p).unwrap();
    assert_eq!(manifest.encode().unwrap(), p.bytes());
    assert_eq!(manifest.engine_id, b"engine-1");
    assert_eq!(manifest.overlap_bytes, MAX_OVERLAP_BYTES);
    assert_eq!(manifest.rules.len(), 2);
    assert_eq!(manifest.rules[0].tier, RuleTier::Quarantine);
    assert_eq!(manifest.rules[1].tier, RuleTier::Advisory);

    // The lower overlap boundary is accepted.
    let zero = p.with("overlapBytes", e::u(0));
    assert_eq!(dec(&zero).unwrap().encode().unwrap(), zero.bytes());

    // One-byte and 255-byte printable IDs are accepted.
    let one_byte = p
        .with("engineID", e::b(b"!"))
        .with("rules", e::list(&[rule(b"~", 1, 0x53)]));
    let manifest = dec(&one_byte).unwrap();
    assert_eq!(manifest.encode().unwrap(), one_byte.bytes());
    assert_eq!(manifest.engine_id, b"!");
    assert_eq!(manifest.rules[0].rule_id, b"~");
    let long_engine = vec![b'e'; MAX_ID_BYTES];
    let long_rule = vec![b'r'; MAX_ID_BYTES];
    let boundary = p
        .with("engineID", e::b(&long_engine))
        .with("rules", e::list(&[rule(&long_rule, 2, 0x53)]));
    let manifest = dec(&boundary).unwrap();
    assert_eq!(manifest.encode().unwrap(), boundary.bytes());
    assert_eq!(manifest.engine_id.len(), MAX_ID_BYTES);
    assert_eq!(manifest.rules[0].rule_id.len(), MAX_ID_BYTES);

    // An empty rules list is valid at the codec layer.
    let empty = p.with("rules", e::list(&[]));
    let manifest = dec(&empty).unwrap();
    assert!(manifest.rules.is_empty());
    assert_eq!(manifest.encode().unwrap(), empty.bytes());
}

#[test]
fn single_field_negatives_assert_the_exact_error() {
    let p = parts();
    // tag
    assert_eq!(
        dec(&p.with("tag", b"pqvcs/rulemanifest/v2\0".to_vec())),
        fail(RecordErrorKind::UnknownRecord, 0)
    );

    // engineID: empty, a non-printable byte, and over 255 bytes
    let engine_at = p.at("engineID");
    assert_eq!(
        dec(&p.with("engineID", e::b(b""))),
        fail(RecordErrorKind::InvalidValue, engine_at + 4)
    );
    assert_eq!(
        dec(&p.with("engineID", e::b(b"eng ine"))),
        fail(RecordErrorKind::InvalidValue, engine_at + 4 + 3)
    );
    let long_engine = vec![b'e'; MAX_ID_BYTES + 1];
    assert_eq!(
        dec(&p.with("engineID", e::b(&long_engine))),
        fail(RecordErrorKind::Malformed, engine_at)
    );

    // engineDigest: wrong K width
    let digest_at = p.at("engineDigest");
    for width in [47usize, 49] {
        assert_eq!(
            dec(&p.with("engineDigest", e::b(&vec![0x41; width]))),
            fail(RecordErrorKind::Malformed, digest_at)
        );
    }

    // overlapBytes above the stated bound, at the last byte of the U
    let overlap_at = p.at("overlapBytes");
    assert_eq!(
        dec(&p.with("overlapBytes", e::u(MAX_OVERLAP_BYTES + 1))),
        fail(RecordErrorKind::InvalidValue, overlap_at + 7)
    );

    // tier is a closed set: 0 and 3 are refused at the last byte of the U
    let item_at = first_item_at(&p);
    for tier in [0u64, 3] {
        let items = [rule(b"rule-a", tier, 0x51), rule(b"rule-b", 2, 0x52)];
        assert_eq!(
            dec(&p.with("rules", e::list(&items))),
            fail(
                RecordErrorKind::InvalidValue,
                tier_last_at(item_at, b"rule-a".len())
            )
        );
    }

    // ruleID: empty, non-printable, and over 255 bytes in the second item
    let second_at = second_item_at(&p);
    let empty_rule = rule(b"", 2, 0x52);
    assert_eq!(
        dec(&p.with("rules", e::list(&[rule(b"rule-a", 1, 0x51), empty_rule]))),
        fail(RecordErrorKind::InvalidValue, second_at + 4)
    );
    let bad_text_rule = rule(b"rule\x7fb", 2, 0x52);
    assert_eq!(
        dec(&p.with("rules", e::list(&[rule(b"rule-a", 1, 0x51), bad_text_rule]))),
        fail(RecordErrorKind::InvalidValue, second_at + 4 + 4)
    );
    let long_rule_id = vec![b'r'; MAX_ID_BYTES + 1];
    let long_rule = rule(&long_rule_id, 2, 0x52);
    assert_eq!(
        dec(&p.with("rules", e::list(&[rule(b"rule-a", 1, 0x51), long_rule]))),
        fail(RecordErrorKind::Malformed, second_at)
    );

    // ruleDigest: wrong K width, malformed at its own N prefix
    let bad_digest = rule_with_digest_width(b"rule-b", 2, 47);
    assert_eq!(
        dec(&p.with("rules", e::list(&[rule(b"rule-a", 1, 0x51), bad_digest]))),
        fail(
            RecordErrorKind::Malformed,
            digest_prefix_at(second_at, b"rule-b".len())
        )
    );

    // rules must be sorted by ruleID bytes, strictly ascending
    let unsorted_first = rule(b"rule-b", 1, 0x51);
    let unsorted_second = rule(b"rule-a", 2, 0x52);
    let unsorted_second_at = first_item_at(&p) + unsorted_first.len() + 4;
    assert_eq!(
        dec(&p.with("rules", e::list(&[unsorted_first, unsorted_second]))),
        fail(RecordErrorKind::InvalidValue, unsorted_second_at)
    );

    // a duplicate ruleID is refused even when the digest differs
    let duplicate = rule(b"rule-a", 2, 0x52);
    let duplicate_at = first_item_at(&p) + rule(b"rule-a", 1, 0x51).len() + 4;
    assert_eq!(
        dec(&p.with("rules", e::list(&[rule(b"rule-a", 1, 0x51), duplicate]))),
        fail(RecordErrorKind::InvalidValue, duplicate_at)
    );

    // a low count leaves the next item as trailing bytes
    let both = [rule(b"rule-a", 1, 0x51), rule(b"rule-b", 2, 0x52)];
    assert_eq!(
        dec(&p.with("rules", list_count(1, &both))),
        fail(RecordErrorKind::TrailingBytes, second_at)
    );
    // a high count cannot fit the minimum item bytes
    assert_eq!(
        dec(&p.with("rules", list_count(3, &both))),
        fail(RecordErrorKind::Malformed, p.at("rules"))
    );

    // trailing bytes: this format has no SH, so even a well-formed one is trailing
    let mut t = p.bytes();
    let trailing_at = t.len();
    t.extend_from_slice(&e::sh_default());
    assert_eq!(
        RuleManifest::decode(&t),
        fail(RecordErrorKind::TrailingBytes, trailing_at)
    );
}

#[test]
fn huge_rule_count_is_malformed_at_the_count_prefix_before_allocation() {
    let p = parts();
    assert_eq!(
        dec(&p.with("rules", vec![0xff; 4])),
        fail(RecordErrorKind::Malformed, p.at("rules"))
    );
}

#[test]
fn truncation_points_are_refused_with_exact_errors() {
    let p = parts();
    let bytes = p.bytes();
    let engine_at = p.at("engineID");
    let digest_at = p.at("engineDigest");
    let overlap_at = p.at("overlapBytes");
    let rules_at = p.at("rules");
    let item_at = first_item_at(&p);
    let tier_at = item_at + 4 + b"rule-a".len();
    let second_at = second_item_at(&p);
    let second_digest_at = digest_prefix_at(second_at, b"rule-b".len());
    let cases = [
        (0usize, RecordErrorKind::Truncated, 0usize),
        (10, RecordErrorKind::Truncated, 10),
        (TAG.len(), RecordErrorKind::Truncated, TAG.len()),
        (engine_at + 2, RecordErrorKind::Truncated, engine_at + 2),
        (engine_at + 6, RecordErrorKind::Malformed, engine_at),
        (digest_at + 2, RecordErrorKind::Truncated, digest_at + 2),
        (digest_at + 8, RecordErrorKind::Malformed, digest_at),
        (overlap_at + 4, RecordErrorKind::Truncated, overlap_at + 4),
        (rules_at + 2, RecordErrorKind::Truncated, rules_at + 2),
        // Once the count is complete, too few remaining bytes for the
        // counted minimum-size items are malformed at the count prefix.
        (rules_at + 4, RecordErrorKind::Malformed, rules_at),
        (item_at + 2, RecordErrorKind::Malformed, rules_at),
        (tier_at + 3, RecordErrorKind::Malformed, rules_at),
        // Near the end the count still fits, so the short final K is
        // malformed at its own N prefix.
        (
            bytes.len() - 1,
            RecordErrorKind::Malformed,
            second_digest_at,
        ),
    ];
    for (cut, kind, offset) in cases {
        assert_eq!(
            RuleManifest::decode(&bytes[..cut]),
            fail(kind, offset),
            "cut {cut}"
        );
    }
}

#[test]
fn companion_gated_admission_always_refuses_even_an_empty_manifest() {
    let p = parts();
    let manifest = dec(&p).unwrap();
    assert_eq!(
        manifest.admit(),
        Err(RecordError::new(RecordErrorKind::NotEnabled, 0))
    );

    let empty = p.with("rules", e::list(&[]));
    let manifest = dec(&empty).unwrap();
    assert!(manifest.rules.is_empty());
    assert_eq!(
        manifest.admit(),
        Err(RecordError::new(RecordErrorKind::NotEnabled, 0))
    );
}

#[test]
fn authorization_requires_the_exact_policy_authorized_digest() {
    let digest = [7u8; 48];
    let other = [8u8; 48];
    assert_eq!(
        RuleManifest::check_authorized(&digest, Some(&digest)),
        Ok(())
    );
    assert_eq!(
        RuleManifest::check_authorized(&digest, None),
        Err(RecordError::new(RecordErrorKind::Incomplete, 0))
    );
    assert_eq!(
        RuleManifest::check_authorized(&digest, Some(&other)),
        Err(RecordError::new(RecordErrorKind::ScopeMismatch, 0))
    );
}
