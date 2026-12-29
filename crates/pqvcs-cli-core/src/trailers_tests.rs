use super::trailers::{
    append_trailers_bytes, append_trailers_str, is_git_trailer_line, parse_trailer,
};

#[test]
fn is_git_trailer_line_accepts_valid_and_rejects_invalid() {
    assert!(is_git_trailer_line(b"Signed-off-by: Alice <a@example.com>"));
    assert!(is_git_trailer_line(b"Co-authored-by: Bob <b@example.com>"));
    assert!(is_git_trailer_line(b"Ord-Signer: 0123abcd"));
    assert!(!is_git_trailer_line(b""));
    assert!(!is_git_trailer_line(b"no colon here"));
    assert!(!is_git_trailer_line(b": missing token"));
    assert!(!is_git_trailer_line(b"Bad Token: value"));
    assert!(!is_git_trailer_line(b"NoSpace:value"));
}

#[test]
fn parse_trailer_handles_colon_and_equals_delimiters() {
    assert_eq!(
        parse_trailer("Reviewed-by: Alice <a@example.com>").unwrap(),
        "Reviewed-by: Alice <a@example.com>"
    );
    assert_eq!(
        parse_trailer("Co-authored-by=Bob <b@example.com>").unwrap(),
        "Co-authored-by: Bob <b@example.com>"
    );
    assert_eq!(
        parse_trailer("Link: https://example.com/item?id=42").unwrap(),
        "Link: https://example.com/item?id=42"
    );
    assert_eq!(
        parse_trailer("Link=https://example.com/item:42").unwrap(),
        "Link: https://example.com/item:42"
    );
    assert!(parse_trailer("no-delimiter").is_err());
    assert!(parse_trailer("Bad Token=val").is_err());
    assert!(parse_trailer("Token=").is_err());
    assert!(parse_trailer("Token:   ").is_err());
    assert!(parse_trailer("Token: line1\nline2").is_err());
}

#[test]
fn append_trailers_str_handles_spacing_and_deduplication() {
    let trailers = vec![
        "Reviewed-by: Alice <a@example.com>".to_owned(),
        "Signed-off-by: Bob <b@example.com>".to_owned(),
    ];
    // Plain body gets a blank line before the trailer block.
    assert_eq!(
        append_trailers_str("Add feature", &trailers),
        "Add feature\n\nReviewed-by: Alice <a@example.com>\nSigned-off-by: Bob <b@example.com>"
    );

    // Existing trailer block appends without extra blank line and deduplicates.
    let existing = "Add feature\n\nReviewed-by: Alice <a@example.com>";
    assert_eq!(
        append_trailers_str(existing, &trailers),
        "Add feature\n\nReviewed-by: Alice <a@example.com>\nSigned-off-by: Bob <b@example.com>"
    );

    // Duplicate incoming trailers are deduplicated.
    let dup = vec![
        "Signed-off-by: Bob <b@example.com>".to_owned(),
        "Signed-off-by: Bob <b@example.com>".to_owned(),
    ];
    assert_eq!(
        append_trailers_str("Add feature", &dup),
        "Add feature\n\nSigned-off-by: Bob <b@example.com>"
    );

    // Empty message produces just the trailer block.
    assert_eq!(
        append_trailers_str("", &dup),
        "Signed-off-by: Bob <b@example.com>"
    );
}

#[test]
fn append_trailers_bytes_copies_unchanged_when_empty_or_already_present() {
    let mut out = Vec::new();
    append_trailers_bytes(&mut out, b"raw\r\n", &[]);
    assert_eq!(out, b"raw\r\n");

    let msg = b"Subject\n\nOrd-Signer: deadbeef\n";
    out.clear();
    append_trailers_bytes(&mut out, msg, &[b"Ord-Signer: deadbeef"]);
    assert_eq!(out, msg);
}
