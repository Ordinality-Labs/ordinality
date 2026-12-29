use super::{
    parse_diff_layout, parse_diff_side_by_side_overflow, resolve_diff_layout,
    resolve_diff_side_by_side_overflow, DiffLayoutMode, DiffSideBySideOverflowMode,
    LayeredPreferences, PrefKey, Preferences,
};

#[test]
fn diff_layout_and_side_by_side_overflow_resolution_and_validation() {
    assert_eq!(
        parse_diff_layout("unified").unwrap(),
        DiffLayoutMode::Unified
    );
    assert_eq!(
        parse_diff_layout("side-by-side").unwrap(),
        DiffLayoutMode::SideBySide
    );
    for bad_val in ["", "side_by_side", "word", "UNIFIED", "sbs"] {
        assert!(
            parse_diff_layout(bad_val).is_err(),
            "expected error for diff.layout={bad_val:?}"
        );
    }

    assert_eq!(
        parse_diff_side_by_side_overflow("wrap").unwrap(),
        DiffSideBySideOverflowMode::Wrap
    );
    assert_eq!(
        parse_diff_side_by_side_overflow("truncate").unwrap(),
        DiffSideBySideOverflowMode::Truncate
    );
    for bad_val in ["", "clip", "WRAP", "ellipsis", "none"] {
        assert!(
            parse_diff_side_by_side_overflow(bad_val).is_err(),
            "expected error for diff.side_by_side_overflow={bad_val:?}"
        );
    }

    let empty = LayeredPreferences::default();
    assert_eq!(
        resolve_diff_layout(None, &empty).unwrap(),
        DiffLayoutMode::Unified
    );
    assert_eq!(
        resolve_diff_layout(Some(DiffLayoutMode::SideBySide), &empty).unwrap(),
        DiffLayoutMode::SideBySide
    );
    assert_eq!(
        resolve_diff_side_by_side_overflow(None, &empty).unwrap(),
        DiffSideBySideOverflowMode::Wrap
    );
    assert_eq!(
        resolve_diff_side_by_side_overflow(Some(DiffSideBySideOverflowMode::Truncate), &empty)
            .unwrap(),
        DiffSideBySideOverflowMode::Truncate
    );

    let mut global = Preferences::new();
    global
        .set(PrefKey::DiffLayout, "side-by-side".to_owned())
        .expect("global diff.layout");
    global
        .set(PrefKey::DiffSideBySideOverflow, "truncate".to_owned())
        .expect("global diff.side_by_side_overflow");
    let global_only = LayeredPreferences::from_layers(global.clone(), Preferences::new());
    assert_eq!(
        resolve_diff_layout(None, &global_only).unwrap(),
        DiffLayoutMode::SideBySide
    );
    assert_eq!(
        resolve_diff_layout(Some(DiffLayoutMode::Unified), &global_only).unwrap(),
        DiffLayoutMode::Unified
    );
    assert_eq!(
        resolve_diff_side_by_side_overflow(None, &global_only).unwrap(),
        DiffSideBySideOverflowMode::Truncate
    );
    assert_eq!(
        resolve_diff_side_by_side_overflow(Some(DiffSideBySideOverflowMode::Wrap), &global_only)
            .unwrap(),
        DiffSideBySideOverflowMode::Wrap
    );

    let mut local = Preferences::new();
    local
        .set(PrefKey::DiffLayout, "unified".to_owned())
        .expect("local diff.layout");
    local
        .set(PrefKey::DiffSideBySideOverflow, "wrap".to_owned())
        .expect("local diff.side_by_side_overflow");
    let layered = LayeredPreferences::from_layers(global, local);
    assert_eq!(
        resolve_diff_layout(None, &layered).unwrap(),
        DiffLayoutMode::Unified
    );
    assert_eq!(
        resolve_diff_side_by_side_overflow(None, &layered).unwrap(),
        DiffSideBySideOverflowMode::Wrap
    );
}
