use pqvcs_cli_mutate::commands::reshape::ReshapeSummary;
use pqvcs_cli_runtime::term::Style;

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

fn assert_parity(summary: &ReshapeSummary, expected_plain: &str) {
    let plain = summary.render(Style::plain());
    let colored = summary.render(Style::colored());
    assert_eq!(plain, expected_plain);
    assert!(!plain.contains('\x1b'));
    assert!(colored.contains("\x1b["));
    assert_eq!(strip_ansi(&colored), plain);
}

#[test]
fn reshape_summary_describe_squash_split_abandon_parity() {
    assert_parity(
        &ReshapeSummary::Describe {
            dry_run: false,
            change_prefix: "chg_1111".into(),
            rev_prefix: "aaaa11112222".into(),
            message: "fix\x1bbug".into(),
            replayed_descendants: 2,
        },
        "described chg_1111 (aaaa11112222): fix\\x1bbug\nreplayed 2 descendants",
    );
    assert_parity(
        &ReshapeSummary::Describe {
            dry_run: true,
            change_prefix: "chg_1111".into(),
            rev_prefix: "aaaa11112222".into(),
            message: String::new(),
            replayed_descendants: 1,
        },
        "would describe chg_1111 (aaaa11112222)\nwould replay 1 descendant",
    );
    assert_parity(
        &ReshapeSummary::Squash {
            dry_run: false,
            source_change_prefix: "chg_src1".into(),
            dest_change_prefix: "chg_dst2".into(),
            new_dest_rev_prefix: "bbbb33334444".into(),
        },
        "squashed chg_src1 into chg_dst2 (bbbb33334444)",
    );
    assert_parity(
        &ReshapeSummary::Squash {
            dry_run: true,
            source_change_prefix: "chg_src1".into(),
            dest_change_prefix: "chg_dst2".into(),
            new_dest_rev_prefix: "bbbb33334444".into(),
        },
        "would squash chg_src1 into chg_dst2 (bbbb33334444)",
    );
    assert_parity(
        &ReshapeSummary::Split {
            dry_run: false,
            target_change_prefix: "chg_tgt0".into(),
            first_change_prefix: "chg_one1".into(),
            first_rev_prefix: "cccc11112222".into(),
            second_change_prefix: "chg_two2".into(),
            second_rev_prefix: "dddd33334444".into(),
        },
        "split chg_tgt0 into chg_one1 (cccc11112222) and chg_two2 (dddd33334444)",
    );
    assert_parity(
        &ReshapeSummary::Split {
            dry_run: true,
            target_change_prefix: "chg_tgt0".into(),
            first_change_prefix: "chg_one1".into(),
            first_rev_prefix: "cccc11112222".into(),
            second_change_prefix: "chg_two2".into(),
            second_rev_prefix: "dddd33334444".into(),
        },
        "would split chg_tgt0 into chg_one1 (cccc11112222) and chg_two2 (dddd33334444)",
    );
    assert_parity(
        &ReshapeSummary::Abandon {
            dry_run: false,
            abandoned_count: 1,
            replayed_descendants: 0,
        },
        "abandoned 1 revision",
    );
    assert_parity(
        &ReshapeSummary::Abandon {
            dry_run: true,
            abandoned_count: 3,
            replayed_descendants: 2,
        },
        "would abandon 3 revisions\nwould replay 2 descendants",
    );
}
