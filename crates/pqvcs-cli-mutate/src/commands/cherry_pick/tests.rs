use super::*;

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for ch in chars.by_ref() {
                if ch == 'm' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn assert_parity(entry: &CherryPickSummaryEntry, expected_plain: &str) -> String {
    let plain = entry.render(Style::plain());
    let colored = entry.render(Style::colored());
    assert_eq!(plain, expected_plain);
    assert!(!plain.contains('\x1b'));
    assert!(colored.contains("\x1b["));
    assert_eq!(strip_ansi(&colored), plain);
    colored
}

#[test]
fn cherry_pick_summary_entry_styling_and_plain_parity() {
    let applied = assert_parity(
        &CherryPickSummaryEntry::AppliedToWorkingCopy {
            dry_run: false,
            source_rev_prefix: "aaaa11112222".into(),
        },
        "applied aaaa11112222 into working copy",
    );
    assert!(applied.contains(&Style::colored().ok("applied")));
    assert!(applied.contains(&Style::colored().revision_id_unique("aaaa11112222")));

    let would_apply = assert_parity(
        &CherryPickSummaryEntry::AppliedToWorkingCopy {
            dry_run: true,
            source_rev_prefix: "aaaa11112222".into(),
        },
        "would apply aaaa11112222 into working copy",
    );
    assert!(would_apply.contains(&Style::colored().header("would apply")));

    let full_change_id = ChangeId::random().unwrap().render();
    let picked = assert_parity(
        &CherryPickSummaryEntry::CherryPicked {
            dry_run: false,
            source_rev_prefix: "bbbb33334444".into(),
            new_change_id: full_change_id.clone(),
            new_rev_prefix: "cccc55556666".into(),
        },
        &format!("cherry-picked bbbb33334444 as {full_change_id} (cccc55556666)"),
    );
    assert!(picked.contains(&Style::colored().ok("cherry-picked")));
    assert!(picked.contains(&Style::colored().revision_id_unique("bbbb33334444")));
    assert!(picked.contains(&Style::colored().change_id_unique(&full_change_id)));
    assert!(picked.contains(&Style::colored().revision_id_unique("cccc55556666")));

    let would_pick = assert_parity(
        &CherryPickSummaryEntry::CherryPicked {
            dry_run: true,
            source_rev_prefix: "bbbb33334444".into(),
            new_change_id: full_change_id.clone(),
            new_rev_prefix: "cccc55556666".into(),
        },
        &format!("would cherry-pick bbbb33334444 as {full_change_id} (cccc55556666)"),
    );
    assert!(would_pick.contains(&Style::colored().header("would cherry-pick")));
}
