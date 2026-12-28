use crate::display::{display_width, truncate_display_width};

#[test]
fn truncate_display_width_handles_ascii_cjk_combining_and_emoji() {
    assert_eq!(truncate_display_width("hello", 0), ("", 0));
    assert_eq!(truncate_display_width("", 10), ("", 0));
    assert_eq!(truncate_display_width("hello", 10), ("hello", 5));
    assert_eq!(truncate_display_width("hello", 5), ("hello", 5));
    assert_eq!(truncate_display_width("hello", 3), ("hel", 3));

    // CJK wide characters (2 columns each).
    assert_eq!(truncate_display_width("日本語", 6), ("日本語", 6));
    assert_eq!(truncate_display_width("日本語", 5), ("日本", 4));
    assert_eq!(truncate_display_width("日本語", 4), ("日本", 4));
    assert_eq!(truncate_display_width("日本語", 3), ("日", 2));
    assert_eq!(truncate_display_width("日本語", 1), ("", 0));
    assert_eq!(truncate_display_width("a日本", 2), ("a", 1));
    assert_eq!(truncate_display_width("a日本", 3), ("a日", 3));

    // Combining marks stay attached to the base character.
    assert_eq!(truncate_display_width("e\u{0301}x", 1), ("e\u{0301}", 1));
    assert_eq!(truncate_display_width("e\u{0301}x", 2), ("e\u{0301}x", 2));

    // Emoji (2 columns) and variation selector sequences never exceed max_width.
    assert_eq!(truncate_display_width("😀abc", 1), ("", 0));
    assert_eq!(truncate_display_width("😀abc", 2), ("😀", 2));
    assert_eq!(truncate_display_width("😀abc", 3), ("😀a", 3));

    for max_w in 0..=6 {
        let (slice, width) = truncate_display_width("a❤️b日本😀", max_w);
        assert_eq!(width, display_width(slice));
        assert!(
            width <= max_w,
            "width {width} > max_w {max_w} for {slice:?}"
        );
    }
}
