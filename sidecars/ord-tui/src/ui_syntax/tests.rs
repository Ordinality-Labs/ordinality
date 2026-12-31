use super::{
    detect_language, tokenize_line, Language, TokenKind, TokenSpan, MAX_SYNTAX_LINE_BYTES,
};

#[test]
fn detects_all_supported_languages_and_special_basenames() {
    let cases = [
        ("src/lib.rs", Some(Language::Rust)),
        ("app/main.py", Some(Language::Python)),
        ("web/index.jsx", Some(Language::JavaScript)),
        ("web/types.tsx", Some(Language::TypeScript)),
        ("cmd/server.go", Some(Language::Go)),
        ("include/foo.h", Some(Language::C)),
        ("src/engine.cpp", Some(Language::Cpp)),
        ("Main.java", Some(Language::Java)),
        ("config.jsonc", Some(Language::Json)),
        ("Cargo.toml", Some(Language::Toml)),
        ("Cargo.lock", Some(Language::Toml)),
        (".github/workflows/ci.yml", Some(Language::Yaml)),
        ("Makefile", Some(Language::Shell)),
        ("Dockerfile", Some(Language::Shell)),
        (".bashrc", Some(Language::Shell)),
        ("scripts/check.sh", Some(Language::Shell)),
        ("db/schema.sql", Some(Language::Sql)),
        ("README.md", Some(Language::Markdown)),
        ("notes.txt", None),
        ("LICENSE", None),
        ("", None),
    ];
    for (path, expected) in cases {
        assert_eq!(detect_language(path.as_bytes()), expected, "path `{path}`");
    }
}

#[test]
fn tokenize_preserves_exact_bytes_and_classifies_rust_tokens() {
    let line = "pub fn greet<'a>(n: usize) -> String { \"hi \\\"there\\\"\" } // note 42";
    let spans = tokenize_line(line, Language::Rust, MAX_SYNTAX_LINE_BYTES);
    let joined: String = spans.iter().map(|s| s.text).collect();
    assert_eq!(joined, line);

    assert!(spans.contains(&TokenSpan {
        kind: TokenKind::Keyword,
        text: "pub",
    }));
    assert!(spans.contains(&TokenSpan {
        kind: TokenKind::Keyword,
        text: "fn",
    }));
    assert!(spans.contains(&TokenSpan {
        kind: TokenKind::Type,
        text: "usize",
    }));
    assert!(spans.contains(&TokenSpan {
        kind: TokenKind::Type,
        text: "String",
    }));
    assert!(spans.contains(&TokenSpan {
        kind: TokenKind::String,
        text: "\"hi \\\"there\\\"\"",
    }));
    assert!(spans.contains(&TokenSpan {
        kind: TokenKind::Comment,
        text: "// note 42",
    }));
}

#[test]
fn oversized_line_falls_back_to_single_plain_span() {
    let long = format!("let x = {};", "1".repeat(MAX_SYNTAX_LINE_BYTES));
    let spans = tokenize_line(&long, Language::Rust, MAX_SYNTAX_LINE_BYTES);
    assert_eq!(spans.len(), 1);
    assert_eq!(spans[0].kind, TokenKind::Plain);
    assert_eq!(spans[0].text, long.as_str());
}
