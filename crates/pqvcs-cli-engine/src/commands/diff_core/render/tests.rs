use pqvcs_cli_runtime::term::strip_ansi;

use super::*;

fn text_file_diff(path: &[u8], patch: &str) -> FileDiff {
    FileDiff {
        path: path.to_vec(),
        old_path: None,
        similarity: None,
        change: DiffChangeKind::Modified,
        before_kind: Some(EntryKind::File),
        after_kind: Some(EntryKind::File),
        binary: false,
        insertions: Some(1),
        deletions: Some(1),
        patch: Some(patch.to_owned()),
    }
}

#[test]
fn patch_render_mode_resolves_from_terminal_pager_and_color() {
    let plain = Presentation::plain();
    assert_eq!(
        PatchRenderMode::from_presentation(false, plain),
        PatchRenderMode::Raw
    );
    assert_eq!(
        PatchRenderMode::from_presentation(true, plain),
        PatchRenderMode::TerminalSanitized
    );
    assert_eq!(
        PatchRenderMode::from_presentation(
            false,
            Presentation {
                pager: true,
                ..plain
            },
        ),
        PatchRenderMode::TerminalSanitized
    );
    assert_eq!(
        PatchRenderMode::from_presentation(
            false,
            Presentation {
                color: true,
                ..plain
            },
        ),
        PatchRenderMode::TerminalSanitized
    );
}

#[test]
fn raw_mode_preserves_crlf_and_backslashes_verbatim() {
    let text_diff = crate::commands::file_diff::diff_text_lines(
        b"ctx\\dir\r\nold\\path\r\n",
        b"ctx\\dir\r\nnew\\path\r\n",
        crate::commands::file_diff::DEFAULT_CONTEXT_LINES,
    );
    let patch = format!(
        "diff --ord a/win.txt b/win.txt\n--- a/win.txt\n+++ b/win.txt\n{}",
        text_diff.hunks
    );
    let diffs = [text_file_diff(b"win.txt", &patch)];
    let mut rendered = String::new();
    render_patches_styled(&mut rendered, &diffs, Style::plain(), PatchRenderMode::Raw);

    assert_eq!(rendered, patch);
    assert!(rendered.contains(" ctx\\dir\r\n"), "{rendered:?}");
    assert!(rendered.contains("-old\\path\r\n"), "{rendered:?}");
    assert!(rendered.contains("+new\\path\r\n"), "{rendered:?}");
}

#[test]
fn terminal_sanitized_mode_escapes_ansi_crlf_bidi_and_backslashes_without_double_escaping() {
    let before = b"\tctx\\dir\r\n\x1b[31mold\r\n";
    let after = "\tctx\\dir\r\n\t\u{202e}new\\val\r\n".as_bytes();
    let text_diff = crate::commands::file_diff::diff_text_lines(
        before,
        after,
        crate::commands::file_diff::DEFAULT_CONTEXT_LINES,
    );
    let patch = format!(
        "diff --ord a/msg.txt b/msg.txt\n--- a/msg.txt\n+++ b/msg.txt\n{}",
        text_diff.hunks
    );
    let diffs = [text_file_diff(b"msg.txt", &patch)];

    let mut plain_sanitized = String::new();
    render_patches_styled(
        &mut plain_sanitized,
        &diffs,
        Style::plain(),
        PatchRenderMode::TerminalSanitized,
    );
    assert!(!plain_sanitized.as_bytes().contains(&0x1b));
    assert!(!plain_sanitized.contains('\r'));
    assert!(!plain_sanitized.contains('\u{202e}'));
    assert!(
        plain_sanitized.contains(" \tctx\\\\dir\\x0d\n"),
        "{plain_sanitized}"
    );
    assert!(
        plain_sanitized.contains("-\\x1b[31mold\\x0d\n"),
        "{plain_sanitized}"
    );
    assert!(
        plain_sanitized.contains("+\t\\xe2\\x80\\xaenew\\\\val\\x0d\n"),
        "{plain_sanitized}"
    );
    assert!(!plain_sanitized.contains("\\\\\\\\"));
    assert!(!plain_sanitized.contains("\\\\x1b"));

    let mut colored = String::new();
    render_patches_styled(
        &mut colored,
        &diffs,
        Style::colored(),
        PatchRenderMode::TerminalSanitized,
    );
    assert!(colored.contains("\x1b["), "{colored}");
    assert!(!colored.contains('\r'));
    assert!(!colored.contains('\u{202e}'));
    assert_eq!(strip_ansi(&colored), plain_sanitized);
}

#[test]
fn intraline_highlights_changed_tokens_and_strips_to_plain() {
    let patch = "\
diff --ord a/lib.rs b/lib.rs
--- a/lib.rs
+++ b/lib.rs
@@ -1,3 +1,3 @@
 fn demo() {
-    let count = 10;
+    let count = 42;
 }
";
    let diffs = [text_file_diff(b"lib.rs", patch)];
    let mut plain = String::new();
    let mut colored = String::new();
    render_patches_styled(
        &mut plain,
        &diffs,
        Style::plain(),
        PatchRenderMode::TerminalSanitized,
    );
    render_patches_styled(
        &mut colored,
        &diffs,
        Style::colored(),
        PatchRenderMode::TerminalSanitized,
    );

    assert!(!plain.as_bytes().contains(&0x1b));
    assert!(colored.contains("\x1b[1;7;31m10\x1b[0m"), "{colored}");
    assert!(colored.contains("\x1b[1;7;32m42\x1b[0m"), "{colored}");
    assert_eq!(strip_ansi(&colored), plain);
}

#[test]
fn intraline_preserves_no_newline_markers_and_escapes_ansi() {
    let text_diff = crate::commands::file_diff::diff_text_lines(
        b"hello \x1b[31mold\x1b[0m",
        b"hello \x1b[31mnew\x1b[0m",
        crate::commands::file_diff::DEFAULT_CONTEXT_LINES,
    );
    let patch = format!(
        "diff --ord a/msg.txt b/msg.txt\n--- a/msg.txt\n+++ b/msg.txt\n{}",
        text_diff.hunks
    );
    let diffs = [text_file_diff(b"msg.txt", &patch)];
    let mut plain = String::new();
    let mut colored = String::new();
    render_patches_styled(
        &mut plain,
        &diffs,
        Style::plain(),
        PatchRenderMode::TerminalSanitized,
    );
    render_patches_styled(
        &mut colored,
        &diffs,
        Style::colored(),
        PatchRenderMode::TerminalSanitized,
    );

    assert!(!plain.as_bytes().contains(&0x1b));
    assert!(plain.contains("-hello \\x1b[31mold\\x1b[0m\n"), "{plain}");
    assert!(colored.contains("\x1b[1;7;31m31mold\x1b[0m"), "{colored}");
    assert!(colored.contains("\x1b[1;7;32m31mnew\x1b[0m"), "{colored}");
    assert_eq!(strip_ansi(&colored), plain);
}

#[test]
fn intraline_falls_back_on_long_lines_and_large_runs() {
    let long_a = format!("{}a", "x".repeat(MAX_INTRALINE_LINE_BYTES + 10));
    let long_b = format!("{}b", "x".repeat(MAX_INTRALINE_LINE_BYTES + 10));
    let long_patch = format!(
        "diff --ord a/long.txt b/long.txt\n--- a/long.txt\n+++ b/long.txt\n@@ -1,1 +1,1 @@\n-{long_a}\n+{long_b}\n"
    );
    let diffs = [text_file_diff(b"long.txt", &long_patch)];
    let mut plain = String::new();
    let mut colored = String::new();
    render_patches_styled(
        &mut plain,
        &diffs,
        Style::plain(),
        PatchRenderMode::TerminalSanitized,
    );
    render_patches_styled(
        &mut colored,
        &diffs,
        Style::colored(),
        PatchRenderMode::TerminalSanitized,
    );
    assert!(!colored.contains("\x1b[1;7;31m"));
    assert!(!colored.contains("\x1b[1;7;32m"));
    assert_eq!(strip_ansi(&colored), plain);

    // Large run (> 64 lines) also falls back cleanly.
    let mut big_patch = String::from(
        "diff --ord a/big.txt b/big.txt\n--- a/big.txt\n+++ b/big.txt\n@@ -1,65 +1,65 @@\n",
    );
    for i in 0..=MAX_INTRALINE_RUN_LINES {
        let _ = writeln!(big_patch, "-old line {i}");
    }
    for i in 0..=MAX_INTRALINE_RUN_LINES {
        let _ = writeln!(big_patch, "+new line {i}");
    }
    let big_diffs = [text_file_diff(b"big.txt", &big_patch)];
    let mut big_plain = String::new();
    let mut big_colored = String::new();
    render_patches_styled(
        &mut big_plain,
        &big_diffs,
        Style::plain(),
        PatchRenderMode::TerminalSanitized,
    );
    render_patches_styled(
        &mut big_colored,
        &big_diffs,
        Style::colored(),
        PatchRenderMode::TerminalSanitized,
    );
    assert!(!big_colored.contains("\x1b[1;7;31m"));
    assert!(!big_colored.contains("\x1b[1;7;32m"));
    assert_eq!(strip_ansi(&big_colored), big_plain);
}

#[test]
fn stat_entries_align_paths_and_render_colored_bars() {
    let diffs = vec![
        FileDiff {
            path: b"a.rs".to_vec(),
            old_path: None,
            similarity: None,
            change: DiffChangeKind::Added,
            before_kind: None,
            after_kind: Some(EntryKind::File),
            binary: false,
            insertions: Some(2),
            deletions: Some(0),
            patch: None,
        },
        FileDiff {
            path: b"longer/path.rs".to_vec(),
            old_path: None,
            similarity: None,
            change: DiffChangeKind::Modified,
            before_kind: Some(EntryKind::File),
            after_kind: Some(EntryKind::File),
            binary: false,
            insertions: Some(30),
            deletions: Some(10),
            patch: None,
        },
    ];

    let mut plain = String::new();
    let mut colored = String::new();
    render_stat_entries_styled(&mut plain, &diffs, "", Style::plain());
    render_stat_entries_styled(&mut colored, &diffs, "", Style::colored());

    assert_eq!(
        plain,
        "A a.rs            +2 -0 ++\nM longer/path.rs  +30 -10 +++++++++++++++-----\n"
    );
    assert!(colored.contains("\x1b[32m+++++++++++++++\x1b[0m\x1b[31m-----\x1b[0m"));
    assert_eq!(strip_ansi(&colored), plain);
}

#[test]
fn render_hunk_styled_strips_single_trailing_cr_on_crlf_lines_only() {
    let before = b"ctx\r\nold\rinner\r\ndouble\r\r\n\x1b[31mctl\r\neof_bare\r";
    let after = b"ctx\r\nnew\rinner\r\ndouble\r\r\n\x1b[32mctl\r\neof_bare\r";
    let hunks = crate::commands::file_diff::diff_text_hunks(
        before,
        after,
        crate::commands::file_diff::DEFAULT_CONTEXT_LINES,
    );
    assert_eq!(hunks.len(), 1);

    let mut plain = String::new();
    let mut colored = String::new();
    render_hunk_styled(&mut plain, &hunks[0], Style::plain());
    render_hunk_styled(&mut colored, &hunks[0], Style::colored());

    assert_eq!(strip_ansi(&colored), plain);
    assert!(plain.contains(" ctx\n"), "{plain}");
    assert!(plain.contains("-old\\x0dinner\n"), "{plain}");
    assert!(plain.contains("+new\\x0dinner\n"), "{plain}");
    assert!(plain.contains(" double\\x0d\n"), "{plain}");
    assert!(plain.contains("-\\x1b[31mctl\n"), "{plain}");
    assert!(plain.contains("+\\x1b[32mctl\n"), "{plain}");
    assert!(
        plain.contains(" eof_bare\\x0d\n\\ No newline at end of file\n"),
        "{plain}"
    );
    assert!(!plain.contains("ctx\\x0d"), "{plain}");
    assert!(!plain.contains("inner\\x0d"), "{plain}");
    assert!(!plain.contains("ctl\\x0d"), "{plain}");
}

#[test]
fn syntax_detects_supported_languages_and_falls_back_on_unknown() {
    use super::super::syntax::{detect_language, Language};

    let cases: &[(&[u8], Option<Language>)] = &[
        (b"src/lib.rs", Some(Language::Rust)),
        (b"scripts/run.py", Some(Language::Python)),
        (b"web/app.mjs", Some(Language::JavaScript)),
        (b"web/app.tsx", Some(Language::TypeScript)),
        (b"cmd/main.go", Some(Language::Go)),
        (b"include/util.h", Some(Language::C)),
        (b"src/engine.cpp", Some(Language::Cpp)),
        (b"Main.java", Some(Language::Java)),
        (b"config.json", Some(Language::Json)),
        (b"Cargo.toml", Some(Language::Toml)),
        (b"Cargo.lock", Some(Language::Toml)),
        (b".github/workflows/ci.yml", Some(Language::Yaml)),
        (b"scripts/check.sh", Some(Language::Shell)),
        (b"Makefile", Some(Language::Shell)),
        (b"Dockerfile", Some(Language::Shell)),
        (b"migrations/001.sql", Some(Language::Sql)),
        (b"README.md", Some(Language::Markdown)),
        (b"notes.txt", None),
        (b"LICENSE", None),
        (b"data.unknownext", None),
    ];
    for &(path, expected) in cases {
        assert_eq!(detect_language(path), expected, "path={path:?}");
    }
}

#[test]
fn syntax_highlights_rust_tokens_and_preserves_intraline_emphasis() {
    let patch = "\
diff --ord a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,5 +1,5 @@
 // compute greeting
 pub fn greet(name: &str) -> String {
-    let count: usize = 10;
+    let count: usize = 42;
     format!(\"hi {name} {count}\")
 }
";
    let diffs = [text_file_diff(b"src/lib.rs", patch)];
    let mut plain = String::new();
    let mut colored = String::new();
    render_patches_styled(
        &mut plain,
        &diffs,
        Style::plain(),
        PatchRenderMode::TerminalSanitized,
    );
    render_patches_styled(
        &mut colored,
        &diffs,
        Style::colored(),
        PatchRenderMode::TerminalSanitized,
    );

    assert!(!plain.as_bytes().contains(&0x1b));
    // Context line comment, keywords, types, and string are syntax-colored.
    assert!(
        colored.contains("\x1b[2m// compute greeting\x1b[0m"),
        "{colored}"
    );
    assert!(colored.contains("\x1b[35mpub\x1b[0m"), "{colored}");
    assert!(colored.contains("\x1b[35mfn\x1b[0m"), "{colored}");
    assert!(colored.contains("\x1b[34mstr\x1b[0m"), "{colored}");
    assert!(colored.contains("\x1b[34mString\x1b[0m"), "{colored}");
    assert!(
        colored.contains("\x1b[33m\"hi {name} {count}\"\x1b[0m"),
        "{colored}"
    );
    // Change lines preserve `-`/`+` markers, intraline emphasis, and unchanged syntax tokens.
    assert!(colored.contains("\x1b[31m-\x1b[0m"), "{colored}");
    assert!(colored.contains("\x1b[32m+\x1b[0m"), "{colored}");
    assert!(colored.contains("\x1b[35mlet\x1b[0m"), "{colored}");
    assert!(colored.contains("\x1b[34musize\x1b[0m"), "{colored}");
    assert!(colored.contains("\x1b[1;7;31m10\x1b[0m"), "{colored}");
    assert!(colored.contains("\x1b[1;7;32m42\x1b[0m"), "{colored}");
    assert_eq!(strip_ansi(&colored), plain);
}

#[test]
fn syntax_disabled_option_omits_syntax_colors_and_keeps_diff_colors() {
    let patch = "\
diff --ord a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,3 +1,3 @@
 pub fn demo() {
-    let count = 10;
+    let count = 42;
 }
";
    let diffs = [text_file_diff(b"src/lib.rs", patch)];
    let mut plain = String::new();
    let mut no_syntax = String::new();
    render_patches_styled_with_options(
        &mut plain,
        &diffs,
        Style::plain(),
        PatchRenderOptions {
            word_diff: false,
            syntax: false,
            mode: PatchRenderMode::TerminalSanitized,
        },
    );
    render_patches_styled_with_options(
        &mut no_syntax,
        &diffs,
        Style::colored(),
        PatchRenderOptions {
            word_diff: false,
            syntax: false,
            mode: PatchRenderMode::TerminalSanitized,
        },
    );

    // Context line stays unstyled when syntax is disabled.
    assert!(no_syntax.contains(" pub fn demo() {\n"), "{no_syntax}");
    assert!(!no_syntax.contains("\x1b[35m"), "{no_syntax}");
    // Diff colors and intraline emphasis remain active.
    assert!(no_syntax.contains("\x1b[1;7;31m10\x1b[0m"), "{no_syntax}");
    assert!(no_syntax.contains("\x1b[1;7;32m42\x1b[0m"), "{no_syntax}");
    assert_eq!(strip_ansi(&no_syntax), plain);
}

#[test]
fn syntax_handles_multiple_languages_unknown_extensions_and_untrusted_bytes() {
    let samples: &[(&[u8], &str, &str)] = &[
        (
            b"app.py",
            "@@ -1,2 +1,2 @@\n def run(n: int): # doc\n-    return \"old\" + str(1)\n+    return \"new\" + str(2)\n",
            "\x1b[35mdef\x1b[0m",
        ),
        (
            b"query.sql",
            "@@ -1,2 +1,2 @@\n -- fetch users\n-SELECT id FROM users WHERE active = 0;\n+SELECT id FROM users WHERE active = 1;\n",
            "\x1b[2m-- fetch users\x1b[0m",
        ),
        (
            b"config.toml",
            "@@ -1,2 +1,2 @@\n [package]\n-edition = \"2021\"\n+edition = \"2024\"\n",
            "\x1b[34m[package]\x1b[0m",
        ),
        (
            b"README.md",
            "@@ -1,2 +1,2 @@\n # Title\n-Use `old`\n+Use `new`\n",
            "\x1b[35m# Title\x1b[0m",
        ),
        (
            b"notes.txt",
            "@@ -1,2 +1,2 @@\n fn not_highlighted() {\n-    let a = 1;\n+    let a = 2;\n",
            " fn not_highlighted() {\n",
        ),
    ];

    for &(path, hunks, expected_fragment) in samples {
        let path_str = std::str::from_utf8(path).unwrap();
        let patch = format!(
            "diff --ord a/{path_str} b/{path_str}\n--- a/{path_str}\n+++ b/{path_str}\n{hunks}"
        );
        let diffs = [text_file_diff(path, &patch)];
        let mut plain = String::new();
        let mut colored = String::new();
        render_patches_styled(
            &mut plain,
            &diffs,
            Style::plain(),
            PatchRenderMode::TerminalSanitized,
        );
        render_patches_styled(
            &mut colored,
            &diffs,
            Style::colored(),
            PatchRenderMode::TerminalSanitized,
        );
        assert!(
            colored.contains(expected_fragment),
            "path={path_str} missing {expected_fragment:?} in:\n{colored}"
        );
        assert_eq!(strip_ansi(&colored), plain, "path={path_str}");
    }

    // Untrusted ANSI escape inside a Rust string literal is escaped BEFORE tokenization.
    let raw_before = b"let s = \"\x1b[31mhi\";\n";
    let raw_after = b"let s = \"\x1b[32mhi\";\n";
    let td = crate::commands::file_diff::diff_text_lines(
        raw_before,
        raw_after,
        crate::commands::file_diff::DEFAULT_CONTEXT_LINES,
    );
    let patch = format!(
        "diff --ord a/evil.rs b/evil.rs\n--- a/evil.rs\n+++ b/evil.rs\n{}",
        td.hunks
    );
    let diffs = [text_file_diff(b"evil.rs", &patch)];
    let mut plain = String::new();
    let mut colored = String::new();
    render_patches_styled(
        &mut plain,
        &diffs,
        Style::plain(),
        PatchRenderMode::TerminalSanitized,
    );
    render_patches_styled(
        &mut colored,
        &diffs,
        Style::colored(),
        PatchRenderMode::TerminalSanitized,
    );
    assert!(plain.contains("\\x1b[31mhi"), "{plain}");
    assert_eq!(strip_ansi(&colored), plain);

    // Raw mode remains byte-verbatim even when syntax: true.
    let mut raw = String::new();
    render_patches_styled_with_options(
        &mut raw,
        &diffs,
        Style::colored(),
        PatchRenderOptions {
            word_diff: false,
            syntax: true,
            mode: PatchRenderMode::Raw,
        },
    );
    assert_eq!(raw, patch);
}

#[test]
fn syntax_skips_lines_exceeding_cap() {
    let long_line = format!("let x = \"{}\";", "a".repeat(MAX_INTRALINE_LINE_BYTES + 16));
    let patch = format!(
        "diff --ord a/min.rs b/min.rs\n--- a/min.rs\n+++ b/min.rs\n@@ -1,1 +1,1 @@\n {long_line}\n"
    );
    let diffs = [text_file_diff(b"min.rs", &patch)];
    let mut plain = String::new();
    let mut colored = String::new();
    render_patches_styled(
        &mut plain,
        &diffs,
        Style::plain(),
        PatchRenderMode::TerminalSanitized,
    );
    render_patches_styled(
        &mut colored,
        &diffs,
        Style::colored(),
        PatchRenderMode::TerminalSanitized,
    );
    assert!(!colored.contains("\x1b[35mlet\x1b[0m"), "{colored}");
    assert_eq!(strip_ansi(&colored), plain);
}

#[test]
fn syntax_keeps_plain_only_change_lines_as_single_styled_span() {
    let patch = "\
diff --ord a/src/lib.rs b/src/lib.rs
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1 +1,2 @@
-old
+new
+more
";
    let diffs = [text_file_diff(b"src/lib.rs", patch)];
    let style = Style::colored();
    let mut colored = String::new();
    render_patches_styled(
        &mut colored,
        &diffs,
        style,
        PatchRenderMode::TerminalSanitized,
    );

    assert!(colored.contains(&style.added("+more")), "{colored}");
}

#[test]
fn side_by_side_pairs_runs_highlights_intraline_and_strips_to_plain() {
    let patch = "\
diff --ord a/lib.rs b/lib.rs
--- a/lib.rs
+++ b/lib.rs
@@ -1,3 +1,3 @@
 fn demo() {
-    let count = 10;
+    let count = 42;
 }
";
    let diffs = [text_file_diff(b"lib.rs", patch)];
    let mut plain = String::new();
    let mut colored = String::new();
    render_patches_with_layout(
        &mut plain,
        &diffs,
        Style::plain(),
        PatchLayout::SideBySide { width: 80 },
        false,
        PatchRenderMode::Raw,
    );
    render_patches_with_layout(
        &mut colored,
        &diffs,
        Style::colored(),
        PatchLayout::SideBySide { width: 80 },
        true,
        PatchRenderMode::Raw,
    );

    assert!(!plain.as_bytes().contains(&0x1b));
    assert!(plain.contains("  1  fn demo() {"), "{plain}");
    assert!(plain.contains("  2 -    let count = 10;"), "{plain}");
    assert!(plain.contains("|   2 +    let count = 42;"), "{plain}");
    assert!(colored.contains("\x1b[1;7;31m10\x1b[0m"), "{colored}");
    assert!(colored.contains("\x1b[1;7;32m42\x1b[0m"), "{colored}");
    assert_eq!(strip_ansi(&colored), plain);

    // Every hunk body row aligns the center divider at the exact same column.
    let divider_cols: Vec<usize> = plain
        .lines()
        .skip(4)
        .filter_map(|line| {
            let idx = line.find(" |")?;
            Some(crate::display::display_width(&line[..idx]))
        })
        .collect();
    assert_eq!(divider_cols.len(), 3, "{plain}");
    assert!(
        divider_cols.iter().all(|&c| c == divider_cols[0]),
        "misaligned dividers: {divider_cols:?}\n{plain}"
    );
}

#[test]
fn side_by_side_handles_uneven_runs_and_no_newline_markers() {
    let patch = "\
diff --ord a/uneven.txt b/uneven.txt
--- a/uneven.txt
+++ b/uneven.txt
@@ -1,4 +1,3 @@
 keep
-del one
-del two
-del three
\\ No newline at end of file
+add one
+add two
\\ No newline at end of file
";
    let diffs = [text_file_diff(b"uneven.txt", patch)];
    let mut plain = String::new();
    let mut colored = String::new();
    render_patches_with_layout(
        &mut plain,
        &diffs,
        Style::plain(),
        PatchLayout::SideBySide { width: 80 },
        false,
        PatchRenderMode::TerminalSanitized,
    );
    render_patches_with_layout(
        &mut colored,
        &diffs,
        Style::colored(),
        PatchLayout::SideBySide { width: 80 },
        true,
        PatchRenderMode::TerminalSanitized,
    );

    assert!(plain.contains("  2 -del one"), "{plain}");
    assert!(plain.contains("|   2 +add one"), "{plain}");
    assert!(plain.contains("  3 -del two"), "{plain}");
    assert!(plain.contains("|   3 +add two"), "{plain}");
    assert!(plain.contains("  4 -del three"), "{plain}");
    assert!(plain.contains("\\ No newline at end of file"), "{plain}");
    assert_eq!(strip_ansi(&colored), plain);

    // Also test add-only run (more adds than deletes).
    let add_heavy = "\
diff --ord a/add.txt b/add.txt
--- a/add.txt
+++ b/add.txt
@@ -1,2 +1,4 @@
 top
-old
+new1
+new2
+new3
";
    let add_diffs = [text_file_diff(b"add.txt", add_heavy)];
    let mut add_plain = String::new();
    let mut add_colored = String::new();
    render_patches_with_layout(
        &mut add_plain,
        &add_diffs,
        Style::plain(),
        PatchLayout::SideBySide { width: 80 },
        false,
        PatchRenderMode::TerminalSanitized,
    );
    render_patches_with_layout(
        &mut add_colored,
        &add_diffs,
        Style::colored(),
        PatchLayout::SideBySide { width: 80 },
        true,
        PatchRenderMode::TerminalSanitized,
    );
    assert!(add_plain.contains("|   3 +new2"), "{add_plain}");
    assert!(add_plain.contains("|   4 +new3"), "{add_plain}");
    assert_eq!(strip_ansi(&add_colored), add_plain);
}

#[test]
fn side_by_side_aligns_cjk_emoji_combining_and_tabs_and_escapes_controls() {
    let before = "\t日本語😀old\x1b[31m\r\n\te\u{0301}tail\n".as_bytes();
    let after = "\t日本語😀new\u{202e}rtl\r\n\te\u{0301}tail\n".as_bytes();
    let text_diff = crate::commands::file_diff::diff_text_lines(
        before,
        after,
        crate::commands::file_diff::DEFAULT_CONTEXT_LINES,
    );
    let patch = format!(
        "diff --ord a/uni.txt b/uni.txt\n--- a/uni.txt\n+++ b/uni.txt\n{}",
        text_diff.hunks
    );
    let diffs = [text_file_diff(b"uni.txt", &patch)];
    let mut plain = String::new();
    let mut colored = String::new();
    render_patches_with_layout(
        &mut plain,
        &diffs,
        Style::plain(),
        PatchLayout::SideBySide { width: 70 },
        false,
        PatchRenderMode::Raw,
    );
    render_patches_with_layout(
        &mut colored,
        &diffs,
        Style::colored(),
        PatchLayout::SideBySide { width: 70 },
        true,
        PatchRenderMode::Raw,
    );

    // Always sanitized even when PatchRenderMode::Raw is passed, and tabs are expanded.
    assert!(!plain.as_bytes().contains(&0x1b), "{plain:?}");
    assert!(!plain.contains('\t'), "{plain:?}");
    assert!(!plain.contains('\r'), "{plain:?}");
    assert!(!plain.contains('\u{202e}'), "{plain:?}");
    assert!(plain.contains("    日本語😀old\\x1b[31m"), "{plain}");
    assert!(plain.contains("    日本語😀new\\xe2\\x80\\xae"), "{plain}");
    assert_eq!(strip_ansi(&colored), plain);

    // Verify exact display-width alignment of the center divider across all body lines.
    let divider_cols: Vec<usize> = plain
        .lines()
        .skip(4)
        .filter_map(|line| {
            let idx = line.find(" |")?;
            Some(crate::display::display_width(&line[..idx]))
        })
        .collect();
    assert_eq!(divider_cols.len(), 2, "{plain}");
    assert_eq!(divider_cols[0], divider_cols[1], "{plain}");
}

#[test]
fn side_by_side_falls_back_to_unified_below_min_width_and_handles_large_runs_and_headers() {
    let patch = "\
diff --ord a/narrow.rs b/narrow.rs
--- a/narrow.rs
+++ b/narrow.rs
@@ -1,2 +1,2 @@
-old_value
+new_value
 keep
";
    let diffs = [text_file_diff(b"narrow.rs", patch)];
    let mut fallback = String::new();
    let mut unified = String::new();
    render_patches_with_layout(
        &mut fallback,
        &diffs,
        Style::plain(),
        PatchLayout::SideBySide {
            width: MIN_SIDE_BY_SIDE_WIDTH - 1,
        },
        false,
        PatchRenderMode::Raw,
    );
    render_patches_styled(
        &mut unified,
        &diffs,
        Style::plain(),
        PatchRenderMode::TerminalSanitized,
    );
    assert_eq!(fallback, unified);

    // Binary / rename header without hunks renders cleanly without panicking.
    let meta_patch = "\
diff --ord a/old.bin b/new.bin
similarity index 100%
rename from old.bin
rename to new.bin
Binary files a/old.bin and b/new.bin differ
";
    let meta_diffs = [text_file_diff(b"new.bin", meta_patch)];
    let mut meta_plain = String::new();
    let mut meta_colored = String::new();
    render_patches_with_layout(
        &mut meta_plain,
        &meta_diffs,
        Style::plain(),
        PatchLayout::SideBySide { width: 80 },
        false,
        PatchRenderMode::TerminalSanitized,
    );
    render_patches_with_layout(
        &mut meta_colored,
        &meta_diffs,
        Style::colored(),
        PatchLayout::SideBySide { width: 80 },
        true,
        PatchRenderMode::TerminalSanitized,
    );
    assert!(meta_plain.contains("rename from old.bin"), "{meta_plain}");
    assert!(
        meta_plain.contains("Binary files a/old.bin and b/new.bin differ"),
        "{meta_plain}"
    );
    assert_eq!(strip_ansi(&meta_colored), meta_plain);

    // Large run (> MAX_INTRALINE_RUN_LINES) and long lines (> MAX_INTRALINE_LINE_BYTES)
    // still render side-by-side without intraline emphasis or panics.
    let mut big_patch = String::from(
        "diff --ord a/big.txt b/big.txt\n--- a/big.txt\n+++ b/big.txt\n@@ -1,65 +1,65 @@\n",
    );
    for i in 0..=MAX_INTRALINE_RUN_LINES {
        let _ = writeln!(big_patch, "-old line {i}");
    }
    for i in 0..=MAX_INTRALINE_RUN_LINES {
        let _ = writeln!(big_patch, "+new line {i}");
    }
    let big_diffs = [text_file_diff(b"big.txt", &big_patch)];
    let mut big_plain = String::new();
    let mut big_colored = String::new();
    render_patches_with_layout(
        &mut big_plain,
        &big_diffs,
        Style::plain(),
        PatchLayout::SideBySide { width: 80 },
        false,
        PatchRenderMode::TerminalSanitized,
    );
    render_patches_with_layout(
        &mut big_colored,
        &big_diffs,
        Style::colored(),
        PatchLayout::SideBySide { width: 80 },
        true,
        PatchRenderMode::TerminalSanitized,
    );
    assert!(big_plain.contains(" | "), "{big_plain}");
    assert!(!big_colored.contains("\x1b[1;7;31m"));
    assert!(!big_colored.contains("\x1b[1;7;32m"));
    assert_eq!(strip_ansi(&big_colored), big_plain);
}
