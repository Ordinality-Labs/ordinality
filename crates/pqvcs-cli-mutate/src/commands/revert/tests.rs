use super::*;
use pqvcs_kernel::hash::HashAlgorithm;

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

fn assert_parity(entry: &RevertSummaryEntry, expected_plain: &str) -> String {
    let plain = entry.render(Style::plain());
    let colored = entry.render(Style::colored());
    assert_eq!(plain, expected_plain);
    assert!(!plain.contains('\x1b'));
    assert!(colored.contains("\x1b["));
    assert_eq!(strip_ansi(&colored), plain);
    colored
}

#[test]
fn revert_summary_entry_styling_and_plain_parity() {
    let applied = assert_parity(
        &RevertSummaryEntry::AppliedToWorkingCopy {
            dry_run: false,
            source_rev_prefix: "aaaa11112222".into(),
        },
        "reverted aaaa11112222 into working copy",
    );
    assert!(applied.contains(&Style::colored().ok("reverted")));
    assert!(applied.contains(&Style::colored().revision_id_unique("aaaa11112222")));

    let would_apply = assert_parity(
        &RevertSummaryEntry::AppliedToWorkingCopy {
            dry_run: true,
            source_rev_prefix: "aaaa11112222".into(),
        },
        "would revert aaaa11112222 into working copy",
    );
    assert!(would_apply.contains(&Style::colored().header("would revert")));

    let full_change_id = ChangeId::random().unwrap().render();
    let reverted = assert_parity(
        &RevertSummaryEntry::Reverted {
            dry_run: false,
            source_rev_prefix: "bbbb33334444".into(),
            new_change_id: full_change_id.clone(),
            new_rev_prefix: "cccc55556666".into(),
        },
        &format!("reverted bbbb33334444 as {full_change_id} (cccc55556666)"),
    );
    assert!(reverted.contains(&Style::colored().ok("reverted")));
    assert!(reverted.contains(&Style::colored().revision_id_unique("bbbb33334444")));
    assert!(reverted.contains(&Style::colored().change_id_unique(&full_change_id)));
    assert!(reverted.contains(&Style::colored().revision_id_unique("cccc55556666")));

    let would_revert = assert_parity(
        &RevertSummaryEntry::Reverted {
            dry_run: true,
            source_rev_prefix: "bbbb33334444".into(),
            new_change_id: full_change_id.clone(),
            new_rev_prefix: "cccc55556666".into(),
        },
        &format!("would revert bbbb33334444 as {full_change_id} (cccc55556666)"),
    );
    assert!(would_revert.contains(&Style::colored().header("would revert")));
}

#[test]
fn format_revert_description_uses_subject_or_prefix() {
    let rev_id = ObjectId::of_encoded(HashAlgorithm::Sha384, b"sample-rev");
    let desc = format_revert_description(&rev_id, b"add faulty feature\n\nmore details");
    let rendered = String::from_utf8(desc).unwrap();
    assert_eq!(
        rendered,
        format!(
            "Revert \"add faulty feature\"\n\nThis reverts revision {}.",
            rev_id.render()
        )
    );

    let empty_desc = format_revert_description(&rev_id, b"   \n  ");
    let rendered_empty = String::from_utf8(empty_desc).unwrap();
    assert_eq!(
        rendered_empty,
        format!(
            "Revert revision {}\n\nThis reverts revision {}.",
            rev_prefix(&rev_id),
            rev_id.render()
        )
    );
}
