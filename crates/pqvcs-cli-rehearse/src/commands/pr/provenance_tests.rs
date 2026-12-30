//! Unit tests for PR provenance marker helpers.

use super::provenance::{
    format_provenance_block, has_provenance_block, upsert_provenance_block,
    PROVENANCE_BEGIN_MARKER, PROVENANCE_END_MARKER,
};

#[test]
fn inserts_into_empty_or_whitespace_body_without_leading_blank_lines() {
    let mut empty = String::new();
    upsert_provenance_block(&mut empty, "## Provenance Summary (main..feat)\n");
    assert_eq!(
        empty,
        format!("{PROVENANCE_BEGIN_MARKER}\n## Provenance Summary (main..feat)\n{PROVENANCE_END_MARKER}")
    );
    assert!(has_provenance_block(&empty));

    let mut spaces = "   \n\t\n".to_owned();
    upsert_provenance_block(&mut spaces, "## Provenance Summary (main..feat)\n");
    assert_eq!(spaces, empty);
}

#[test]
fn upsert_is_idempotent_and_preserves_surrounding_text_and_sibling_blocks() {
    let mut body = String::from(
        "User summary above.\n\n<!-- ord-stack:begin -->\nstack table\n<!-- ord-stack:end -->\n\n<!-- ord-proof:begin -->\nproof block\n<!-- ord-proof:end -->\n\nFooter note.",
    );
    assert!(!has_provenance_block(&body));

    upsert_provenance_block(&mut body, "## Provenance Summary (main..feat)\n- v1\n");
    let after_first = body.clone();
    assert_eq!(body.matches(PROVENANCE_BEGIN_MARKER).count(), 1);
    assert_eq!(body.matches(PROVENANCE_END_MARKER).count(), 1);
    assert!(body.contains("User summary above."));
    assert!(body.contains("<!-- ord-stack:begin -->\nstack table\n<!-- ord-stack:end -->"));
    assert!(body.contains("<!-- ord-proof:begin -->\nproof block\n<!-- ord-proof:end -->"));
    assert!(body.contains("Footer note."));

    // Re-running with identical content is a no-op.
    upsert_provenance_block(&mut body, "## Provenance Summary (main..feat)\n- v1\n");
    assert_eq!(body, after_first);

    // Updating with new content replaces only the provenance block in place.
    upsert_provenance_block(&mut body, "## Provenance Summary (main..feat)\n- v2\n");
    assert_eq!(body.matches(PROVENANCE_BEGIN_MARKER).count(), 1);
    assert_eq!(body.matches(PROVENANCE_END_MARKER).count(), 1);
    assert!(body.contains("- v2"));
    assert!(!body.contains("- v1"));
    assert!(body.contains("User summary above."));
    assert!(body.contains("<!-- ord-stack:begin -->\nstack table\n<!-- ord-stack:end -->"));
    assert!(body.contains("<!-- ord-proof:begin -->\nproof block\n<!-- ord-proof:end -->"));
    assert!(body.contains("Footer note."));
    assert!(!body.contains("\n\n\n"));
}

#[test]
fn format_block_trims_trailing_newlines() {
    let block = format_provenance_block("\n## Provenance Summary\n\n");
    assert_eq!(
        block,
        format!("{PROVENANCE_BEGIN_MARKER}\n## Provenance Summary\n{PROVENANCE_END_MARKER}")
    );
}
