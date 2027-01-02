use super::hunks::{
    format_bounded_hunk_preview, format_bounded_on_disk_preview, parse_conflict_hunks,
    replace_conflict_hunk, replace_remaining_conflict_hunks, ConflictBlockKind, HunkError,
    HunkSideSelector,
};

#[test]
fn parses_and_replaces_multi_hunk_merge_preserving_other_hunks_and_manual_edits() {
    let input = concat!(
        "header line\n",
        "<<<<<<< ours\n",
        "ours hunk 1\n",
        "||||||| base\n",
        "base hunk 1\n",
        "=======\n",
        "theirs hunk 1\n",
        ">>>>>>> theirs\n",
        "manual edit between hunks\n",
        "<<<<<<< ours\n",
        "ours hunk 2\n",
        "||||||| base\n",
        "base hunk 2\n",
        "=======\n",
        "theirs hunk 2\n",
        ">>>>>>> theirs\n",
        "footer line\n",
    );

    let hunks = parse_conflict_hunks(input.as_bytes()).unwrap();
    assert_eq!(hunks.len(), 2);
    assert_eq!(hunks[0].index, 1);
    assert_eq!(hunks[0].kind, ConflictBlockKind::Merge);
    assert_eq!(hunks[0].start_line, 2);
    assert_eq!(hunks[0].end_line, 8);
    assert_eq!(hunks[0].available_sides, vec!["ours", "base", "theirs"]);
    assert_eq!(hunks[1].index, 2);
    assert_eq!(hunks[1].start_line, 10);
    assert_eq!(hunks[1].end_line, 16);

    // Resolve hunk 1 with ours.
    let step1 = replace_conflict_hunk(input.as_bytes(), 1, HunkSideSelector::Current).unwrap();
    assert_eq!(step1.remaining_hunks, 1);
    assert!(step1.has_remaining_markers);
    let expected_step1 = concat!(
        "header line\n",
        "ours hunk 1\n",
        "manual edit between hunks\n",
        "<<<<<<< ours\n",
        "ours hunk 2\n",
        "||||||| base\n",
        "base hunk 2\n",
        "=======\n",
        "theirs hunk 2\n",
        ">>>>>>> theirs\n",
        "footer line\n",
    );
    assert_eq!(
        String::from_utf8(step1.bytes.clone()).unwrap(),
        expected_step1
    );

    // Resolve the remaining hunk (now hunk 1) with theirs.
    let step2 = replace_conflict_hunk(&step1.bytes, 1, HunkSideSelector::Other).unwrap();
    assert_eq!(step2.remaining_hunks, 0);
    assert!(!step2.has_remaining_markers);
    let expected_step2 = concat!(
        "header line\n",
        "ours hunk 1\n",
        "manual edit between hunks\n",
        "theirs hunk 2\n",
        "footer line\n",
    );
    assert_eq!(String::from_utf8(step2.bytes).unwrap(), expected_step2);
}

#[test]
fn supports_undo_run_and_rebase_markers() {
    let undo = concat!(
        "<<<<<<< current\n",
        "cur\n",
        "||||||| after agent run\n",
        "after\n",
        "=======\n",
        "before\n",
        ">>>>>>> before agent run\n",
    );
    let hunks = parse_conflict_hunks(undo.as_bytes()).unwrap();
    assert_eq!(hunks.len(), 1);
    assert_eq!(hunks[0].kind, ConflictBlockKind::UndoRun);
    assert_eq!(hunks[0].available_sides, vec!["current", "after", "before"]);
    let rep = replace_conflict_hunk(undo.as_bytes(), 1, HunkSideSelector::Base).unwrap();
    assert_eq!(rep.bytes, b"after\n");
    assert_eq!(rep.remaining_hunks, 0);

    let rebase = concat!(
        "<<<<<<< ours (destination)\n",
        "dest\n",
        "||||||| base\n",
        "orig\n",
        "=======\n",
        "rebased\n",
        ">>>>>>> theirs (rebased)\n",
    );
    let hunks = parse_conflict_hunks(rebase.as_bytes()).unwrap();
    assert_eq!(hunks.len(), 1);
    assert_eq!(hunks[0].kind, ConflictBlockKind::Rebase);
    let rep = replace_conflict_hunk(rebase.as_bytes(), 1, HunkSideSelector::Other).unwrap();
    assert_eq!(rep.bytes, b"rebased\n");
}

#[test]
fn supports_stacked_multi_sided_conflict_blocks() {
    let multi = concat!(
        "top\n",
        "<<<<<<< conflict (3 sides)\n",
        "+++++++ side 1\n",
        "alpha\n",
        "------- base 1\n",
        "base-a\n",
        "+++++++ side 2\n",
        "beta\n",
        "------- base 2\n",
        "base-b\n",
        "+++++++ side 3\n",
        "gamma\n",
        ">>>>>>> conflict ends\n",
        "bottom\n",
    );
    let hunks = parse_conflict_hunks(multi.as_bytes()).unwrap();
    assert_eq!(hunks.len(), 1);
    assert_eq!(hunks[0].kind, ConflictBlockKind::StackedMulti);
    assert_eq!(
        hunks[0].available_sides,
        vec!["side-1", "base-1", "side-2", "base-2", "side-3"]
    );

    let rep = replace_conflict_hunk(multi.as_bytes(), 1, HunkSideSelector::AddIndex(2)).unwrap();
    assert_eq!(
        String::from_utf8(rep.bytes).unwrap(),
        "top\ngamma\nbottom\n"
    );
    assert_eq!(rep.remaining_hunks, 0);
    assert!(!rep.has_remaining_markers);

    let rep_base =
        replace_conflict_hunk(multi.as_bytes(), 1, HunkSideSelector::BaseIndex(1)).unwrap();
    assert_eq!(
        String::from_utf8(rep_base.bytes).unwrap(),
        "top\nbase-b\nbottom\n"
    );
}

#[test]
fn preserves_crlf_line_endings_byte_for_byte() {
    let crlf = concat!(
        "line1\r\n",
        "<<<<<<< ours\r\n",
        "ours-1\r\n",
        "||||||| base\r\n",
        "base-1\r\n",
        "=======\r\n",
        "theirs-1\r\n",
        ">>>>>>> theirs\r\n",
        "middle\r\n",
        "<<<<<<< ours\r\n",
        "ours-2\r\n",
        "||||||| base\r\n",
        "base-2\r\n",
        "=======\r\n",
        "theirs-2\r\n",
        ">>>>>>> theirs\r\n",
        "end\r\n",
    );
    let rep = replace_conflict_hunk(crlf.as_bytes(), 2, HunkSideSelector::Base).unwrap();
    let expected = concat!(
        "line1\r\n",
        "<<<<<<< ours\r\n",
        "ours-1\r\n",
        "||||||| base\r\n",
        "base-1\r\n",
        "=======\r\n",
        "theirs-1\r\n",
        ">>>>>>> theirs\r\n",
        "middle\r\n",
        "base-2\r\n",
        "end\r\n",
    );
    assert_eq!(rep.bytes, expected.as_bytes());
    assert_eq!(rep.remaining_hunks, 1);
}

#[test]
fn fails_closed_on_nested_malformed_and_out_of_range() {
    let nested = concat!(
        "<<<<<<< ours\n",
        "<<<<<<< ours\n",
        "inner\n",
        "=======\n",
        "other\n",
        ">>>>>>> theirs\n",
        ">>>>>>> theirs\n",
    );
    assert!(matches!(
        parse_conflict_hunks(nested.as_bytes()),
        Err(HunkError::NestedMarker { line: 2 })
    ));

    let mismatched = concat!(
        "<<<<<<< ours\n",
        "a\n",
        "=======\n",
        "b\n",
        ">>>>>>> before agent run\n",
    );
    assert!(matches!(
        parse_conflict_hunks(mismatched.as_bytes()),
        Err(HunkError::MalformedMarker { line: 5, .. })
    ));

    let unclosed = "<<<<<<< ours\na\n=======\nb\n";
    assert!(matches!(
        parse_conflict_hunks(unclosed.as_bytes()),
        Err(HunkError::MalformedMarker { line: 1, .. })
    ));

    let stray = "normal\n>>>>>>> theirs\n";
    assert!(matches!(
        parse_conflict_hunks(stray.as_bytes()),
        Err(HunkError::MalformedMarker { line: 2, .. })
    ));

    let valid = "<<<<<<< ours\na\n=======\nb\n>>>>>>> theirs\n";
    assert!(matches!(
        replace_conflict_hunk(valid.as_bytes(), 0, HunkSideSelector::Current),
        Err(HunkError::HunkOutOfRange {
            requested: 0,
            available: 1
        })
    ));
    assert!(matches!(
        replace_conflict_hunk(valid.as_bytes(), 2, HunkSideSelector::Current),
        Err(HunkError::HunkOutOfRange {
            requested: 2,
            available: 1
        })
    ));
    let err_zero = replace_conflict_hunk(b"clean text\n", 1, HunkSideSelector::Current)
        .expect_err("zero hunks should fail");
    assert_eq!(
        err_zero,
        HunkError::HunkOutOfRange {
            requested: 1,
            available: 0
        }
    );
    assert!(
        err_zero
            .to_string()
            .contains("'ord resolve --mark-resolved -- <path>'"),
        "expected path placeholder in HunkOutOfRange hint, got: {err_zero}"
    );
    assert!(matches!(
        replace_conflict_hunk(valid.as_bytes(), 1, HunkSideSelector::Base),
        Err(HunkError::SideNotAvailable { hunk: 1, .. })
    ));

    assert!(matches!(
        parse_conflict_hunks(b"binary\0data"),
        Err(HunkError::NotUtf8Text)
    ));
}

#[test]
fn bounded_hunk_and_on_disk_previews_include_hunk_headers() {
    let input = concat!(
        "ctx1\n",
        "<<<<<<< ours\n",
        "a\n",
        "||||||| base\n",
        "b\n",
        "=======\n",
        "c\n",
        ">>>>>>> theirs\n",
        "ctx2\n",
    );
    let single = format_bounded_hunk_preview(input.as_bytes(), 1, 1).unwrap();
    assert!(single.contains("@@ hunk 1/1 (lines 2-8) @@"));
    assert!(single.contains("ctx1"));
    assert!(single.contains("ctx2"));

    let disk = format_bounded_on_disk_preview(input.as_bytes(), 1).unwrap();
    assert!(disk.contains("@@ lines 1-9 @@"));
    assert!(disk.contains("<<<<<<< ours"));
}

#[test]
fn replace_conflict_hunk_keep_both_splices_diff3_and_rejects_stacked_multi() {
    let merge_crlf = concat!(
        "head\r\n",
        "<<<<<<< ours\r\n",
        "import a;\r\n",
        "||||||| base\r\n",
        "import base;\r\n",
        "=======\r\n",
        "import b;\r\n",
        ">>>>>>> theirs\r\n",
        "tail\r\n",
    );
    let rep = replace_conflict_hunk(merge_crlf.as_bytes(), 1, HunkSideSelector::Both).unwrap();
    assert_eq!(rep.bytes, b"head\r\nimport a;\r\nimport b;\r\ntail\r\n");
    assert_eq!(rep.remaining_hunks, 0);
    assert!(!rep.has_remaining_markers);

    let undo = concat!(
        "<<<<<<< current\n",
        "cur-line\n",
        "||||||| after agent run\n",
        "after-line\n",
        "=======\n",
        "before-line\n",
        ">>>>>>> before agent run\n",
    );
    let undo_rep = replace_conflict_hunk(undo.as_bytes(), 1, HunkSideSelector::Both).unwrap();
    assert_eq!(undo_rep.bytes, b"cur-line\nbefore-line\n");

    let rebase = concat!(
        "<<<<<<< ours (destination)\n",
        "dest-line\n",
        "=======\n",
        "rebased-line\n",
        ">>>>>>> theirs (rebased)\n",
    );
    let rebase_rep = replace_conflict_hunk(rebase.as_bytes(), 1, HunkSideSelector::Both).unwrap();
    assert_eq!(rebase_rep.bytes, b"dest-line\nrebased-line\n");

    let multi = concat!(
        "<<<<<<< conflict (3 sides)\n",
        "+++++++ side 1\n",
        "alpha\n",
        "+++++++ side 2\n",
        "beta\n",
        "+++++++ side 3\n",
        "gamma\n",
        ">>>>>>> conflict ends\n",
    );
    assert!(matches!(
        replace_conflict_hunk(multi.as_bytes(), 1, HunkSideSelector::Both),
        Err(HunkError::SideNotAvailable {
            hunk: 1,
            ref side,
            ..
        }) if side == "both"
    ));
}

#[test]
fn side_bytes_exposes_raw_slices_for_diff3_and_stacked_multi() {
    let merge = concat!(
        "<<<<<<< ours\n",
        "ours line\n",
        "||||||| base\n",
        "base line\n",
        "=======\n",
        "theirs line\n",
        ">>>>>>> theirs\n",
    );
    let hunks = parse_conflict_hunks(merge.as_bytes()).unwrap();
    assert_eq!(
        hunks[0].side_bytes(merge.as_bytes(), HunkSideSelector::Current),
        Some(b"ours line\n" as &[u8])
    );
    assert_eq!(
        hunks[0].side_bytes(merge.as_bytes(), HunkSideSelector::Base),
        Some(b"base line\n" as &[u8])
    );
    assert_eq!(
        hunks[0].side_bytes(merge.as_bytes(), HunkSideSelector::Other),
        Some(b"theirs line\n" as &[u8])
    );
    assert_eq!(
        hunks[0].side_bytes(merge.as_bytes(), HunkSideSelector::Both),
        None
    );
    assert_eq!(
        hunks[0].side_bytes(merge.as_bytes(), HunkSideSelector::AddIndex(2)),
        None
    );

    let multi = concat!(
        "<<<<<<< conflict (3 sides)\n",
        "+++++++ side 1\n",
        "one\n",
        "+++++++ side 2\n",
        "two\n",
        "+++++++ side 3\n",
        "three\n",
        ">>>>>>> conflict ends\n",
    );
    let mhunks = parse_conflict_hunks(multi.as_bytes()).unwrap();
    assert_eq!(
        mhunks[0].side_bytes(multi.as_bytes(), HunkSideSelector::AddIndex(0)),
        Some(b"one\n" as &[u8])
    );
    assert_eq!(
        mhunks[0].side_bytes(multi.as_bytes(), HunkSideSelector::AddIndex(1)),
        Some(b"two\n" as &[u8])
    );
    assert_eq!(
        mhunks[0].side_bytes(multi.as_bytes(), HunkSideSelector::AddIndex(2)),
        Some(b"three\n" as &[u8])
    );
    assert_eq!(
        mhunks[0].side_bytes(multi.as_bytes(), HunkSideSelector::Base),
        None
    );
}

#[test]
fn replace_remaining_conflict_hunks_replaces_from_start_and_fails_closed_on_missing_side() {
    let input = concat!(
        "head\r\n",
        "<<<<<<< ours\r\n",
        "o1\r\n",
        "||||||| base\r\n",
        "b1\r\n",
        "=======\r\n",
        "t1\r\n",
        ">>>>>>> theirs\r\n",
        "manual-1\r\n",
        "<<<<<<< ours\r\n",
        "o2\r\n",
        "||||||| base\r\n",
        "b2\r\n",
        "=======\r\n",
        "t2\r\n",
        ">>>>>>> theirs\r\n",
        "manual-2\r\n",
        "<<<<<<< ours\r\n",
        "o3\r\n",
        "=======\r\n",
        "t3\r\n",
        ">>>>>>> theirs\r\n",
        "tail\r\n",
    );

    // Replace from hunk 2 onward with theirs: hunk 1 and manual edits preserved verbatim.
    let mid =
        replace_remaining_conflict_hunks(input.as_bytes(), 2, HunkSideSelector::Other).unwrap();
    assert_eq!(mid.replaced_hunks, 2);
    assert_eq!(mid.remaining_hunks, 1);
    assert!(mid.has_remaining_markers);
    let mid_str = String::from_utf8(mid.bytes).unwrap();
    assert!(mid_str.contains("<<<<<<< ours\r\no1\r\n"), "{mid_str:?}");
    assert!(
        mid_str.ends_with("manual-1\r\nt2\r\nmanual-2\r\nt3\r\ntail\r\n"),
        "{mid_str:?}"
    );

    // Replace all from hunk 1 with both.
    let all_both =
        replace_remaining_conflict_hunks(input.as_bytes(), 1, HunkSideSelector::Both).unwrap();
    assert_eq!(all_both.replaced_hunks, 3);
    assert_eq!(all_both.remaining_hunks, 0);
    assert!(!all_both.has_remaining_markers);
    assert_eq!(
        String::from_utf8(all_both.bytes).unwrap(),
        "head\r\no1\r\nt1\r\nmanual-1\r\no2\r\nt2\r\nmanual-2\r\no3\r\nt3\r\ntail\r\n"
    );

    // Fail closed when hunk 3 lacks `base`, even though hunks 1 and 2 have `base`.
    let err =
        replace_remaining_conflict_hunks(input.as_bytes(), 1, HunkSideSelector::Base).unwrap_err();
    assert!(matches!(
        err,
        HunkError::SideNotAvailable {
            hunk: 3,
            ref side,
            ..
        } if side == "base"
    ));

    // Out-of-range start indices fail closed.
    assert!(matches!(
        replace_remaining_conflict_hunks(input.as_bytes(), 0, HunkSideSelector::Current),
        Err(HunkError::HunkOutOfRange {
            requested: 0,
            available: 3
        })
    ));
    assert!(matches!(
        replace_remaining_conflict_hunks(input.as_bytes(), 4, HunkSideSelector::Current),
        Err(HunkError::HunkOutOfRange {
            requested: 4,
            available: 3
        })
    ));
}
