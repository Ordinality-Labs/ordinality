use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

use super::{
    parse_candidate_index, parse_preview_command, resolve_candidate_prefix, CandidateRow,
    PrefixMatch,
};

fn row(label: &[u8]) -> CandidateRow {
    let op_id = ObjectId::of_encoded(HashAlgorithm::Sha384, label);
    let op_hex = hex::encode(op_id.digest());
    CandidateRow {
        target_view_id: op_id.clone(),
        rendered: op_hex[..12].to_owned(),
        op_id,
        op_hex,
    }
}

#[test]
fn parse_preview_command_accepts_stat_and_diff_variants() {
    assert_eq!(parse_preview_command("s 1"), Some((false, "1")));
    assert_eq!(parse_preview_command("stat 12"), Some((false, "12")));
    assert_eq!(parse_preview_command("S 3"), Some((false, "3")));
    assert_eq!(parse_preview_command("d 2"), Some((true, "2")));
    assert_eq!(parse_preview_command("diff 4"), Some((true, "4")));
    assert_eq!(parse_preview_command("D 5"), Some((true, "5")));
    assert_eq!(parse_preview_command("s"), None);
    assert_eq!(parse_preview_command("d 1 2"), None);
    assert_eq!(parse_preview_command("x 1"), None);
}

#[test]
fn parse_candidate_index_handles_bounds_and_leading_zeros() {
    assert_eq!(parse_candidate_index("1", 5), Some(0));
    assert_eq!(parse_candidate_index("5", 5), Some(4));
    assert_eq!(parse_candidate_index("0", 5), None);
    assert_eq!(parse_candidate_index("6", 5), None);
    assert_eq!(parse_candidate_index("01", 5), None);
    assert_eq!(parse_candidate_index("1a", 5), None);
    assert_eq!(parse_candidate_index("", 5), None);
}

#[test]
fn resolve_candidate_prefix_handles_unique_ambiguous_alg_and_unknown() {
    let r1 = row(b"op-1");
    let r2 = row(b"op-2");
    let prefix1 = r1.op_hex[..8].to_owned();
    let full_with_alg = format!("sha384:{}", &r2.op_hex[..10]);
    let wrong_alg = format!("sha256:{}", &r2.op_hex[..10]);

    let rows = vec![r1.clone(), r2.clone()];

    match resolve_candidate_prefix(&rows, &prefix1) {
        PrefixMatch::Unique(id) => assert_eq!(id, r1.op_id),
        _ => panic!("expected unique match for {prefix1}"),
    }
    match resolve_candidate_prefix(&rows, &full_with_alg) {
        PrefixMatch::Unique(id) => assert_eq!(id, r2.op_id),
        _ => panic!("expected unique match for {full_with_alg}"),
    }
    assert!(matches!(
        resolve_candidate_prefix(&rows, &wrong_alg),
        PrefixMatch::None
    ));
    assert!(matches!(
        resolve_candidate_prefix(&rows, "zzzzzz"),
        PrefixMatch::None
    ));

    // Duplicate hex prefix should report Ambiguous.
    let dup = CandidateRow {
        op_id: r2.op_id.clone(),
        op_hex: r1.op_hex.clone(),
        target_view_id: r2.target_view_id.clone(),
        rendered: r2.rendered.clone(),
    };
    let ambig_rows = vec![r1, dup];
    assert!(matches!(
        resolve_candidate_prefix(&ambig_rows, &prefix1),
        PrefixMatch::Ambiguous
    ));
}
