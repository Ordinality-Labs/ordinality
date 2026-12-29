use super::{display_width, wrap_display_width};

#[test]
fn wrap_display_width_handles_ascii_combining_cjk_emoji_and_edge_cases() {
    assert_eq!(wrap_display_width("", 10), vec![("", 0)]);
    assert_eq!(wrap_display_width("abc", 0), vec![("", 0)]);
    assert_eq!(wrap_display_width("abc", 3), vec![("abc", 3)]);
    assert_eq!(
        wrap_display_width("abcdefg", 3),
        vec![("abc", 3), ("def", 3), ("g", 1)]
    );
    // Combining marks stay attached to their base character across boundaries.
    assert_eq!(
        wrap_display_width("ae\u{0301}bc", 2),
        vec![("ae\u{0301}", 2), ("bc", 2)]
    );
    // Wide CJK and emoji never split mid-glyph and fit within max_width.
    assert_eq!(
        wrap_display_width("a日本語😀b", 4),
        vec![("a日", 3), ("本語", 4), ("😀b", 3)]
    );
    // Single wide glyph when max_width == 1 still makes forward progress without looping.
    assert_eq!(wrap_display_width("日a", 1), vec![("日", 2), ("a", 1)]);
    // Concatenation always reproduces the original string when max_width > 0.
    let sample = "prefix 日本語 café e\u{0301} 😀 suffix";
    for width in [1, 2, 3, 5, 8, 12] {
        let chunks = wrap_display_width(sample, width);
        let rejoined: String = chunks.iter().map(|(s, _)| *s).collect();
        assert_eq!(rejoined, sample, "width={width}");
        if width >= 2 {
            for &(chunk, w) in &chunks {
                assert_eq!(w, display_width(chunk));
                assert!(w <= width, "chunk {chunk:?} exceeded width {width}");
            }
        }
    }
}
