use pqvcs_cli_runtime::term::strip_ansi;
use pqvcs_kernel::history::EntryKind;

use super::{
    highlight_escaped_line, render_hunk_styled, render_patches_styled,
    render_patches_styled_with_options, PatchRenderMode, PatchRenderOptions,
    MAX_INTRALINE_LINE_BYTES,
};
use crate::commands::diff_core::{DiffChangeKind, FileDiff, Language};
use crate::term::Style;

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
        crate::commands::file_diff::WhitespaceOptions::default(),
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
fn highlight_escaped_line_respects_style_and_line_length_cap() {
    let style = Style::colored();
    let sample = "pub fn answer() -> u32 { 42 } // ok";
    assert_eq!(
        highlight_escaped_line(sample, Language::Rust, Style::plain()),
        sample
    );
    let colored = highlight_escaped_line(sample, Language::Rust, style);
    assert!(colored.contains(&style.syntax_keyword("pub")), "{colored}");
    assert!(colored.contains(&style.syntax_keyword("fn")), "{colored}");
    assert!(colored.contains(&style.syntax_type("u32")), "{colored}");
    assert!(colored.contains(&style.syntax_number("42")), "{colored}");
    assert!(
        colored.contains(&style.syntax_comment("// ok")),
        "{colored}"
    );
    assert_eq!(strip_ansi(&colored), sample);

    // Oversized lines (> MAX_INTRALINE_LINE_BYTES) skip tokenization.
    let long_line = format!("let x = \"{}\";", "z".repeat(MAX_INTRALINE_LINE_BYTES + 16));
    assert_eq!(
        highlight_escaped_line(&long_line, Language::Rust, style),
        long_line
    );
}

#[test]
fn render_hunk_styled_highlights_context_changes_and_escapes_ansi_bytes() {
    let long_ctx = format!(
        "let pad = \"{}\";\n",
        "a".repeat(MAX_INTRALINE_LINE_BYTES + 8)
    );
    let before = format!(
        "fn greet() -> &str {{\n    let msg = \"old\";\n    // \x1b[31mctl\n{long_ctx}}}\n"
    );
    let after = format!(
        "fn greet() -> &str {{\n    let msg = \"new\";\n    // \x1b[31mctl\n{long_ctx}}}\n"
    );
    let hunks = crate::commands::file_diff::diff_text_hunks(
        before.as_bytes(),
        after.as_bytes(),
        crate::commands::file_diff::DEFAULT_CONTEXT_LINES,
    );
    assert_eq!(hunks.len(), 1);

    let style = Style::colored();
    let mut plain = String::new();
    let mut colored = String::new();
    let mut no_lang = String::new();
    render_hunk_styled(&mut plain, &hunks[0], Some(Language::Rust), Style::plain());
    render_hunk_styled(&mut colored, &hunks[0], Some(Language::Rust), style);
    render_hunk_styled(&mut no_lang, &hunks[0], None, style);

    assert!(!plain.contains('\x1b'));
    assert_eq!(strip_ansi(&colored), plain);
    assert_eq!(strip_ansi(&no_lang), plain);
    // Context and changed lines highlight Rust tokens when language is provided.
    assert!(colored.contains(&style.syntax_keyword("fn")), "{colored}");
    assert!(colored.contains(&style.syntax_keyword("let")), "{colored}");
    // Embedded ANSI bytes are escaped before SGR wrapping.
    assert!(!colored.contains("\x1b[31mctl"), "{colored}");
    assert!(colored.contains("\\x1b[31mctl"), "{colored}");
    // Oversized context line skips syntax tokenization.
    assert!(colored.contains(&format!(" {long_ctx}")), "{colored}");
    // Passing None disables syntax colors while preserving diff colors.
    assert!(!no_lang.contains(&style.syntax_keyword("fn")), "{no_lang}");
    assert!(!no_lang.contains(&style.syntax_keyword("let")), "{no_lang}");
}
