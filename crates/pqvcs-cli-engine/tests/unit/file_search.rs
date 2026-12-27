use pqvcs_cli_engine::commands::file_search::{is_binary_content, PatternMatcher};

#[test]
fn fixed_strings_match_case_sensitively_and_insensitively() {
    let m = PatternMatcher::compile("a.b", true, false).unwrap();
    assert!(m.is_match(b"xx a.b yy"));
    assert!(!m.is_match(b"xx axb yy"));
    assert!(!m.is_match(b"xx A.B yy"));

    let ci = PatternMatcher::compile("a.b", true, true).unwrap();
    assert!(ci.is_match(b"xx A.B yy"));
    assert!(!ci.is_match(b"xx axb yy"));
}

#[test]
fn regex_supports_core_syntax_and_anchors() {
    let m = PatternMatcher::compile(r"^fn\s+[a-z_][a-z0-9_]*\(\)$", false, false).unwrap();
    assert!(m.is_match(b"fn hello_1()"));
    assert!(!m.is_match(b"  fn hello_1()"));
    assert!(!m.is_match(b"fn hello_1(x)"));

    let alt = PatternMatcher::compile(r"(foo|bar)\d{2,3}", false, false).unwrap();
    assert!(alt.is_match(b"prefix bar42 suffix"));
    assert!(alt.is_match(b"foo123"));
    assert!(!alt.is_match(b"foo1"));
}

#[test]
fn regex_ignore_case_matches_literals_and_classes() {
    let m = PatternMatcher::compile(r"[a-c]+_test", false, true).unwrap();
    assert!(m.is_match(b"ABC_TEST"));
    assert!(m.is_match(b"aBc_tEsT"));
    assert!(!m.is_match(b"def_test"));
}

#[test]
fn invalid_regex_returns_error() {
    assert!(PatternMatcher::compile("(unclosed", false, false).is_err());
    assert!(PatternMatcher::compile("[a-z", false, false).is_err());
    assert!(PatternMatcher::compile("*leading", false, false).is_err());
    assert!(PatternMatcher::compile("a{5,2}", false, false).is_err());
    assert!(PatternMatcher::compile("a{999999}", false, false).is_err());
}

#[test]
fn binary_detection_skips_nul_blobs() {
    assert!(!is_binary_content(b"hello world\nsecond line\n"));
    assert!(is_binary_content(b"\x89PNG\r\n\x1a\n\x00\x00"));
    assert!(is_binary_content(b"text\x00more"));
}

#[test]
fn regex_supports_word_boundaries_and_string_anchors() {
    let wb = PatternMatcher::compile(r"\bmain\b", false, false).unwrap();
    assert!(wb.is_match(b"fn main() {}"));
    assert!(wb.is_match(b"main"));
    assert!(!wb.is_match(b"fn domain() {}"));
    assert!(!wb.is_match(b"main_helper"));
    assert!(!wb.is_match(b""));

    let nwb = PatternMatcher::compile(r"\Bmain\b", false, false).unwrap();
    assert!(nwb.is_match(b"fn domain() {}"));
    assert!(!nwb.is_match(b"fn main() {}"));

    let empty_nwb = PatternMatcher::compile(r"\B", false, false).unwrap();
    assert!(empty_nwb.is_match(b""));
    assert!(empty_nwb.is_match(b"---"));

    let start_end = PatternMatcher::compile(r"\Afoo\z", false, false).unwrap();
    assert!(start_end.is_match(b"foo"));
    assert!(!start_end.is_match(b" foo"));
    assert!(!start_end.is_match(b"foo "));

    let upper_z = PatternMatcher::compile(r"\Abar\Z", false, false).unwrap();
    assert!(upper_z.is_match(b"bar"));
    assert!(!upper_z.is_match(b"bar!"));
}

#[test]
fn regex_rejects_unsupported_alphanumeric_escapes_but_allows_punctuation() {
    for bad in [
        r"\x41", r"\p{L}", r"\u0041", r"\1", r"[\x41]", r"[\b]", r"[\p]",
    ] {
        let err = PatternMatcher::compile(bad, false, false).unwrap_err();
        assert_eq!(err.stable_kind(), "invalid_pattern", "pattern {bad}");
    }

    // Escaped regex metacharacters and punctuation remain literals.
    let punct = PatternMatcher::compile(r"a\.b\(c\)\[\-\]\_\\", false, false).unwrap();
    assert!(punct.is_match(br"a.b(c)[-]_\"));
    assert!(!punct.is_match(br"axb(c)[-]_\"));
}

#[test]
fn literal_occurrence_counter_is_non_overlapping() {
    let m = PatternMatcher::compile("aa", true, false).unwrap();
    assert_eq!(m.count_literal_occurrences(b""), 0);
    assert_eq!(m.count_literal_occurrences(b"a"), 0);
    assert_eq!(m.count_literal_occurrences(b"aa"), 1);
    assert_eq!(m.count_literal_occurrences(b"aaa"), 1);
    assert_eq!(m.count_literal_occurrences(b"aaaa"), 2);
    assert_eq!(m.count_literal_occurrences(b"baaaabaa"), 3);

    let empty = PatternMatcher::compile("", true, false).unwrap();
    assert_eq!(empty.count_literal_occurrences(b"anything"), 0);

    let ci = PatternMatcher::compile("ab", true, true).unwrap();
    assert_eq!(ci.count_literal_occurrences(b"ABabAb"), 3);

    let re = PatternMatcher::compile("a+", false, false).unwrap();
    assert_eq!(re.count_literal_occurrences(b"aaa"), 0);
}

#[test]
fn find_matches_fixed_strings_case_sensitive_and_insensitive() {
    let m = PatternMatcher::compile("aa", true, false).unwrap();
    assert_eq!(m.find_matches(b"baaaabaa"), vec![1..3, 3..5, 6..8]);
    assert!(m.find_matches(b"aba").is_empty());

    let ci = PatternMatcher::compile("café", true, true).unwrap();
    let line = "pre CAFÉ mid Café end".as_bytes();
    let spans = ci.find_matches(line);
    assert_eq!(spans.len(), 2);
    assert_eq!(&line[spans[0].clone()], "CAFÉ".as_bytes());
    assert_eq!(&line[spans[1].clone()], "Café".as_bytes());

    // Invalid UTF-8 bytes preserve original byte offsets.
    let inv = b"\xffFOO\xfeFoo";
    let ci_ascii = PatternMatcher::compile("foo", true, true).unwrap();
    let inv_spans = ci_ascii.find_matches(inv);
    assert_eq!(inv_spans, vec![1..4, 5..8]);

    // Empty fixed string returns no highlight spans.
    let empty = PatternMatcher::compile("", true, false).unwrap();
    assert!(empty.is_match(b"hello"));
    assert!(empty.find_matches(b"hello").is_empty());
}

#[test]
fn find_matches_regex_spans_utf8_boundaries_and_zero_length() {
    let m = PatternMatcher::compile(r"(foo|bar)\d+", false, false).unwrap();
    let line = b"xx foo12 and bar345 yy";
    assert_eq!(m.find_matches(line), vec![3..8, 13..19]);

    // Leftmost-longest on alternation.
    let alt = PatternMatcher::compile(r"a|ab", false, false).unwrap();
    assert_eq!(alt.find_matches(b"ab a"), vec![0..2, 3..4]);

    // Word boundary across multiple hits on one line.
    let wb = PatternMatcher::compile(r"\bmain\b", false, false).unwrap();
    assert_eq!(wb.find_matches(b"main domain main"), vec![0..4, 12..16]);

    // Multi-byte UTF-8 and case-insensitive regex.
    let utf8 = PatternMatcher::compile(r"café", false, true).unwrap();
    let utf8_line = "→ CAFÉ ← café".as_bytes();
    let spans = utf8.find_matches(utf8_line);
    assert_eq!(spans.len(), 2);
    assert_eq!(&utf8_line[spans[0].clone()], "CAFÉ".as_bytes());
    assert_eq!(&utf8_line[spans[1].clone()], "café".as_bytes());

    // Zero-length matches terminate without emitting empty spans.
    let anchor = PatternMatcher::compile("^", false, false).unwrap();
    assert!(anchor.is_match(b"hello"));
    assert!(anchor.find_matches(b"hello").is_empty());

    let star = PatternMatcher::compile("a*", false, false).unwrap();
    assert!(star.is_match(b"bbb"));
    assert!(star.find_matches(b"bbb").is_empty());
    assert_eq!(star.find_matches(b"baab"), vec![1..3]);
    assert!(star.find_matches(b"").is_empty());
}
