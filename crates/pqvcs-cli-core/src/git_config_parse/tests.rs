use super::{logical_lines, split_key_value, strip_comment, unquote};

#[test]
fn logical_lines_handles_plain_crlf_continuations_and_trailing_backslash() {
    assert!(logical_lines("").is_empty());
    assert_eq!(
        logical_lines("alpha\r\nbeta  \n"),
        vec!["alpha".to_owned(), "beta".to_owned()]
    );
    assert_eq!(
        logical_lines("part1 \\\npart2 \\\npart3\nnext"),
        vec!["part1 part2 part3".to_owned(), "next".to_owned()]
    );
    assert_eq!(logical_lines("dangling\\"), vec!["dangling".to_owned()]);
    assert_eq!(logical_lines("\\"), Vec::<String>::new());
}

#[test]
fn split_key_value_handles_equals_whitespace_and_bare_keys() {
    assert_eq!(
        split_key_value("url = https://example.com"),
        ("url", Some(" https://example.com"))
    );
    assert_eq!(split_key_value("url=a=b"), ("url", Some("a=b")));
    assert_eq!(
        split_key_value("excludesFile\t~/.gitignore"),
        ("excludesFile", Some("~/.gitignore"))
    );
    assert_eq!(
        split_key_value("key value with spaces"),
        ("key", Some("value with spaces"))
    );
    assert_eq!(split_key_value("barekey"), ("barekey", None));
    assert_eq!(split_key_value(""), ("", None));
}

#[test]
fn strip_comment_respects_whitespace_quotes_and_escapes() {
    assert_eq!(strip_comment("# full comment"), "");
    assert_eq!(strip_comment("; semicolon comment"), "");
    assert_eq!(strip_comment("val # trailing"), "val ");
    assert_eq!(strip_comment("val ; trailing"), "val ");
    assert_eq!(strip_comment("foo#bar;baz"), "foo#bar;baz");
    assert_eq!(
        strip_comment(r#""quoted # not a comment ; still quoted" # real comment"#),
        r#""quoted # not a comment ; still quoted" "#
    );
    assert_eq!(
        strip_comment(r#""escaped \" # quote" ; comment"#),
        r#""escaped \" # quote" "#
    );
    assert_eq!(
        strip_comment(r#""escaped backslash \\" # comment"#),
        r#""escaped backslash \\" "#
    );
}

#[test]
fn unquote_handles_unquoted_malformed_and_escaped_values() {
    assert_eq!(unquote("plain/path"), "plain/path");
    assert_eq!(unquote("\"unterminated"), "\"unterminated");
    assert_eq!(unquote("unopened\""), "unopened\"");
    assert_eq!(unquote("\""), "\"");
    assert_eq!(unquote("\"\""), "");
    assert_eq!(unquote(r#""hello\n\t\b\"\\x\z""#), "hello\n\t\u{8}\"\\xz");
    assert_eq!(unquote(r#""trailing\""#), "trailing");
}
