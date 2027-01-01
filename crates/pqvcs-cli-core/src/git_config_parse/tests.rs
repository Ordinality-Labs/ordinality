use super::{logical_lines, split_key_value, strip_comment, unquote, worktree_config_enabled};

#[test]
fn logical_lines_handles_plain_crlf_continuations_and_trailing_backslash() {
    assert!(logical_lines("").is_empty());
    assert_eq!(
        logical_lines("alpha\r\nbeta  \n"),
        vec!["alpha".to_owned(), "beta  ".to_owned()]
    );
    assert_eq!(
        logical_lines("part1 \\\npart2 \\\npart3\nnext"),
        vec!["part1 part2 part3".to_owned(), "next".to_owned()]
    );
    assert_eq!(logical_lines("dangling\\"), vec!["dangling".to_owned()]);
    assert_eq!(logical_lines("\\"), Vec::<String>::new());
    // Trailing escaped backslash (even count) must NOT join the next line.
    assert_eq!(
        logical_lines("d = C:\\\\Users\\\\alice\\\\\nother = next\n"),
        vec![
            "d = C:\\\\Users\\\\alice\\\\".to_owned(),
            "other = next".to_owned()
        ]
    );
    // Odd count of trailing backslashes joins the next line while preserving the escaped pair.
    assert_eq!(
        logical_lines("d = C:\\\\\\\nnext\n"),
        vec!["d = C:\\\\next".to_owned()]
    );
    // Spaces after a trailing backslash prevent line continuation.
    assert_eq!(
        logical_lines("val = foo \\ \nbar\n"),
        vec!["val = foo \\ ".to_owned(), "bar".to_owned()]
    );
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
fn strip_comment_respects_inline_markers_quotes_and_escapes() {
    assert_eq!(strip_comment("# full comment"), "");
    assert_eq!(strip_comment("; semicolon comment"), "");
    assert_eq!(strip_comment("val # trailing"), "val ");
    assert_eq!(strip_comment("val ; trailing"), "val ");
    assert_eq!(strip_comment("foo#bar;baz"), "foo");
    assert_eq!(strip_comment("foo;bar#baz"), "foo");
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
    // Unquoted escaped quote must not open a quoted span.
    assert_eq!(strip_comment(r#"foo\"bar#baz"#), r#"foo\"bar"#);
    // Unquoted escaped backslash followed by quote opens a quoted span.
    assert_eq!(strip_comment(r#"foo\\"bar#baz""#), r#"foo\\"bar#baz""#);
    // Trailing backslash at end of input does not panic.
    assert_eq!(strip_comment("trailing\\"), "trailing\\");
}

#[test]
fn unquote_handles_unquoted_escapes_partial_quotes_and_malformed_values() {
    assert_eq!(unquote("plain/path"), "plain/path");
    assert_eq!(unquote("\"unterminated"), "unterminated");
    assert_eq!(unquote("unopened\""), "unopened");
    assert_eq!(unquote("\""), "");
    assert_eq!(unquote("\"\""), "");
    assert_eq!(unquote(r#""hello\n\t\b\"\\x\z""#), "hello\n\t\u{8}\"\\xz");
    assert_eq!(unquote(r#""trailing\""#), "trailing\"");
    assert_eq!(unquote("trailing\\"), "trailing");
    // Unquoted Windows and UNC paths written by `git config`.
    assert_eq!(
        unquote(r"C:\\Users\\alice\\.gitignore"),
        r"C:\Users\alice\.gitignore"
    );
    assert_eq!(
        unquote(r"\\\\server\\share\\.gitignore"),
        r"\\server\share\.gitignore"
    );
    // Partial double quotes.
    assert_eq!(unquote(r#"~/"my ignores""#), "~/my ignores");
    assert_eq!(unquote(r#"foo"bar baz"qux"#), "foobar bazqux");
    // Unquoted escape sequences.
    assert_eq!(unquote(r#"a\nb\tc\bd\\e\"f"#), "a\nb\tc\u{8}d\\e\"f");
}

#[test]
fn worktree_config_enabled_parses_git_booleans_and_precedence() {
    assert!(!worktree_config_enabled(b""));
    assert!(!worktree_config_enabled(
        b"[core]\n\trepositoryformatversion = 1\n"
    ));
    for truthy in [
        b"[extensions]\n\tworktreeConfig = true\n".as_slice(),
        b"[EXTENSIONS]\n\tworktreeconfig = YES\n".as_slice(),
        b"[extensions]\n\tworktreeConfig = on # inline comment\n".as_slice(),
        b"[extensions]\n\tworktreeConfig = 1\n".as_slice(),
        b"[extensions]\n\tworktreeConfig = \"true\";comment\n".as_slice(),
        b"[extensions]\n\tworktreeConfig\n".as_slice(),
    ] {
        assert!(
            worktree_config_enabled(truthy),
            "expected truthy for {:?}",
            String::from_utf8_lossy(truthy)
        );
    }
    for falsy in [
        b"[extensions]\n\tworktreeConfig = false\n".as_slice(),
        b"[extensions]\n\tworktreeConfig = no\n".as_slice(),
        b"[extensions]\n\tworktreeConfig = off\n".as_slice(),
        b"[extensions]\n\tworktreeConfig = 0\n".as_slice(),
        b"[extensions]\n\tworktreeConfig =\n".as_slice(),
        b"[extensions \"sub\"]\n\tworktreeConfig = true\n".as_slice(),
        b"[extensions]\n\tworktreeConfig = true\n\tworktreeConfig = false\n".as_slice(),
    ] {
        assert!(
            !worktree_config_enabled(falsy),
            "expected falsy for {:?}",
            String::from_utf8_lossy(falsy)
        );
    }
    // Last value wins when re-enabled.
    assert!(worktree_config_enabled(
        b"[extensions]\n\tworktreeConfig = false\n\tworktreeConfig = true\n"
    ));
}
