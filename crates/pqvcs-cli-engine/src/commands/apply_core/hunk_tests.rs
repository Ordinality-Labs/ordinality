//! Unit tests for incremental exact hunk validation.

use super::{apply_hunks_exact, ExactHunkValidator};
use crate::commands::apply_core::parser::{Hunk, HunkLine, HunkLineKind};

fn ctx(s: &str) -> HunkLine {
    HunkLine {
        kind: HunkLineKind::Context,
        content: s.as_bytes().to_vec(),
        has_newline: true,
    }
}

fn del(s: &str) -> HunkLine {
    HunkLine {
        kind: HunkLineKind::Delete,
        content: s.as_bytes().to_vec(),
        has_newline: true,
    }
}

fn add(s: &str) -> HunkLine {
    HunkLine {
        kind: HunkLineKind::Add,
        content: s.as_bytes().to_vec(),
        has_newline: true,
    }
}

fn make_hunk(old_start: usize, lines: Vec<HunkLine>) -> Hunk {
    let old_count = lines
        .iter()
        .filter(|l| matches!(l.kind, HunkLineKind::Context | HunkLineKind::Delete))
        .count();
    let new_count = lines
        .iter()
        .filter(|l| matches!(l.kind, HunkLineKind::Context | HunkLineKind::Add))
        .count();
    Hunk {
        header: format!("@@ -{old_start},{old_count} +{old_start},{new_count} @@"),
        old_start,
        old_count,
        new_start: old_start,
        new_count,
        lines,
    }
}

#[test]
fn incremental_validator_matches_apply_hunks_exact_and_preserves_state_on_rejection() {
    let original = b"l1\nl2\nl3\nl4\nl5\nl6\nl7\nl8\n".to_vec();
    let mut validator = ExactHunkValidator::new(original.clone());
    let mut accepted = Vec::new();

    // Hunk 1: expands 1 line into 3 lines at l2 (line_delta becomes +2).
    let h1 = make_hunk(
        1,
        vec![
            ctx("l1"),
            del("l2"),
            add("l2a"),
            add("l2b"),
            add("l2c"),
            ctx("l3"),
        ],
    );
    assert!(validator.validate_next(&h1).is_ok());
    accepted.push(h1);
    assert!(apply_hunks_exact(&original, &accepted).is_ok());

    // Hunk 2 (bad): does not match; must fail and leave (cursor, line_delta) untouched.
    let bad = make_hunk(4, vec![ctx("l4"), del("nonexistent"), add("x"), ctx("l6")]);
    let err = validator.validate_next(&bad).unwrap_err();
    assert_eq!(err.hunk_index, 2);

    // Hunk 3: matches l7 after bad hunk was rejected.
    let h3 = make_hunk(6, vec![ctx("l6"), del("l7"), add("l7-fixed"), ctx("l8")]);
    assert!(validator.validate_next(&h3).is_ok());
    accepted.push(h3);

    let applied = apply_hunks_exact(&original, &accepted).unwrap();
    assert_eq!(
        applied,
        b"l1\nl2a\nl2b\nl2c\nl3\nl4\nl5\nl6\nl7-fixed\nl8\n"
    );
}

#[test]
fn count_exact_occurrences_reuses_split_lines_including_no_trailing_newline() {
    let original = b"dup\nmid\ndup\nend".to_vec();
    let validator = ExactHunkValidator::new(original);

    assert_eq!(validator.count_exact_occurrences(&[b"dup\n"]), 2);
    assert_eq!(validator.count_exact_occurrences(&[b"end"]), 1);
    assert_eq!(validator.count_exact_occurrences(&[b"end\n"]), 0);
    assert_eq!(validator.count_exact_occurrences(&[b"dup\n", b"mid\n"]), 1);
    assert_eq!(validator.count_exact_occurrences(&[]), 0);
}
