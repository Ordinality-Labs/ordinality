use pqvcs_cli_git::git::remotes::ResolvedUpstream;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId};

use super::output::{append_dry_run_footers, format_dry_run_header, render_switch_output};
use super::{OrphanedSnapshot, SwitchPlan};
use crate::head::LocalHead;
use crate::term::{strip_ansi, Style};
use crate::wc::checkout::CheckoutReport;

fn fake_object_id(seed: u8) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, &[seed; 8])
}

fn fake_change(seed: u8, description: &[u8]) -> Change {
    Change {
        id: ChangeId([seed; 16]),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree: fake_object_id(seed.wrapping_add(1)),
        description: description.to_vec(),
        time: 0,
    }
}

fn base_plan(description: &[u8]) -> SwitchPlan {
    SwitchPlan {
        current: fake_change(0x11, b"current"),
        target_rev: fake_object_id(0x22),
        target_change: fake_change(0x33, description),
        next_tree: fake_object_id(0x44),
        next_branches: Vec::new(),
        next_head: LocalHead::Attached(b"main".to_vec()),
        created_branch: false,
        upstream: None,
        carried_edits: false,
        edit_in_place: false,
        orphaned: None,
        conflicts: Vec::new(),
    }
}

fn sample_upstream(display: &str) -> ResolvedUpstream {
    ResolvedUpstream {
        remote: "origin".to_owned(),
        merge: "refs/heads/main".to_owned(),
        display: display.to_owned(),
        full_ref: "refs/remotes/origin/main".to_owned(),
    }
}

#[test]
fn render_switch_output_styles_all_header_variants_with_plain_parity() {
    let op = fake_object_id(0xaa);
    let report = CheckoutReport::default();

    let mut attached = base_plan(b"feat: add auth");
    attached.next_head = LocalHead::Attached(b"feat/auth".to_vec());

    let mut created = base_plan(b"init payments");
    created.next_head = LocalHead::Attached(b"feat/payments".to_vec());
    created.created_branch = true;

    let mut created_tracking = base_plan(b"track upstream");
    created_tracking.next_head = LocalHead::Attached(b"feat/upstream".to_vec());
    created_tracking.created_branch = true;
    created_tracking.upstream = Some(sample_upstream("origin/main"));

    let mut detached = base_plan(b"detached commit");
    detached.next_head = LocalHead::Detached;

    let mut edit_in_place = base_plan(b"edit target");
    edit_in_place.next_head = LocalHead::Detached;
    edit_in_place.edit_in_place = true;

    for (plan, expected_fragment, expected_subject) in [
        (
            &attached,
            "switched to branch feat/auth (",
            ": feat: add auth\n",
        ),
        (
            &created,
            "switched to new branch feat/payments (",
            ": init payments\n",
        ),
        (
            &created_tracking,
            "switched to new branch feat/upstream (",
            ", tracking origin/main: track upstream\n",
        ),
        (&detached, "HEAD is now detached at ", ": detached commit\n"),
        (
            &edit_in_place,
            "editing ",
            " in place (HEAD is detached): edit target\n",
        ),
    ] {
        let plain = render_switch_output("switch", plan, &op, &report, false, Style::plain());
        let colored = render_switch_output("switch", plan, &op, &report, false, Style::colored());
        assert!(!plain.contains('\x1b'), "plain output had ANSI: {plain:?}");
        assert!(
            colored.contains('\x1b'),
            "colored output lacked ANSI: {colored:?}"
        );
        assert_eq!(strip_ansi(&colored), plain);
        assert!(plain.contains(expected_fragment), "plain was: {plain:?}");
        assert!(plain.ends_with(expected_subject), "plain was: {plain:?}");
    }
}

#[test]
fn render_switch_output_handles_empty_whitespace_multiline_and_control_descriptions() {
    let op = fake_object_id(0xbb);
    let report = CheckoutReport::default();

    for empty_desc in [b"".as_slice(), b"   \t\r\nsecond line", b"  \r\n"] {
        let plan = base_plan(empty_desc);
        let plain = render_switch_output("next", &plan, &op, &report, false, Style::plain());
        let colored = render_switch_output("next", &plan, &op, &report, false, Style::colored());
        assert_eq!(strip_ansi(&colored), plain);
        assert!(
            !plain.contains(": "),
            "empty subject added separator: {plain:?}"
        );
        assert!(
            plain.ends_with(")\n"),
            "unexpected trailing characters: {plain:?}"
        );

        let dry_header = format_dry_run_header(&plan);
        assert!(
            !dry_header.contains(": "),
            "empty subject added dry-run separator: {dry_header:?}"
        );
        assert!(!dry_header.ends_with(' '), "trailing space: {dry_header:?}");
    }

    let multiline = base_plan(b"  first line \x1b[31mred\x1b[0m\x07  \r\nsecond line\nthird");
    let plain = render_switch_output("prev", &multiline, &op, &report, false, Style::plain());
    let colored = render_switch_output("prev", &multiline, &op, &report, false, Style::colored());
    assert!(
        !plain.contains('\x1b'),
        "raw escape leaked into plain: {plain:?}"
    );
    assert!(
        !plain.contains('\x07'),
        "raw bell leaked into plain: {plain:?}"
    );
    assert!(
        !plain.contains("second line"),
        "second line leaked: {plain:?}"
    );
    assert!(
        plain.ends_with(": first line \\x1b[31mred\\x1b[0m\\x07\n"),
        "unexpected escaped subject: {plain:?}"
    );
    assert_eq!(strip_ansi(&colored), plain);

    let dry_header = format_dry_run_header(&multiline);
    assert!(!dry_header.contains('\x1b'));
    assert!(!dry_header.contains("second line"));
    assert!(dry_header.ends_with(": first line \\x1b[31mred\\x1b[0m\\x07"));
}

#[test]
fn render_switch_output_escapes_untrusted_branch_and_upstream_before_ansi_wrapping() {
    let op = fake_object_id(0xcc);
    let report = CheckoutReport::default();

    let mut plan = base_plan(b"subject");
    plan.next_head = LocalHead::Attached(b"feat/\x1b[31mevil".to_vec());
    plan.created_branch = true;
    plan.upstream = Some(sample_upstream("origin/\x1b[32mup\x07"));

    let plain = render_switch_output("switch", &plan, &op, &report, false, Style::plain());
    let colored = render_switch_output("switch", &plan, &op, &report, false, Style::colored());
    assert!(!plain.contains('\x1b'));
    assert!(!plain.contains('\x07'));
    assert!(plain.contains("feat/\\x1b[31mevil"));
    assert!(plain.contains("tracking origin/\\x1b[32mup\\x07"));
    assert_eq!(strip_ansi(&colored), plain);

    let dry_header = format_dry_run_header(&plan);
    assert!(!dry_header.contains('\x1b'));
    assert!(!dry_header.contains('\x07'));
    assert!(dry_header.contains("feat/\\x1b[31mevil"));
    assert!(dry_header.contains("(tracking origin/\\x1b[32mup\\x07)"));
}

#[test]
fn render_switch_output_and_dry_run_footers_style_conflicts_and_orphans() {
    let op = fake_object_id(0xdd);
    let report = CheckoutReport::default();

    for (conflict_count, expected_human, expected_dry) in [
        (
            1usize,
            "1 conflicted path; run 'ord resolve --list' to inspect",
            "would create 1 conflict",
        ),
        (
            2usize,
            "2 conflicted paths; run 'ord resolve --list' to inspect",
            "would create 2 conflicts",
        ),
    ] {
        let mut plan = base_plan(b"carry with conflicts");
        plan.carried_edits = true;
        plan.conflicts = (0..conflict_count)
            .map(|i| format!("file{i}.rs").into_bytes())
            .collect();
        plan.orphaned = Some(OrphanedSnapshot {
            change_id: ChangeId([0x55; 16]),
            revision: fake_object_id(0x66),
        });

        let plain = render_switch_output("switch", &plan, &op, &report, false, Style::plain());
        let colored = render_switch_output("switch", &plan, &op, &report, false, Style::colored());
        assert!(!plain.contains('\x1b'));
        assert!(colored.contains('\x1b'));
        assert_eq!(strip_ansi(&colored), plain);
        assert!(plain.contains(expected_human));
        assert!(plain.contains("warning: discarded unsaved edits were snapshotted in "));

        let mut dry_plain = String::new();
        append_dry_run_footers(&mut dry_plain, &plan, Style::plain());
        let mut dry_colored = String::new();
        append_dry_run_footers(&mut dry_colored, &plan, Style::colored());
        assert!(!dry_plain.contains('\x1b'));
        assert!(dry_colored.contains('\x1b'));
        assert_eq!(strip_ansi(&dry_colored), dry_plain);
        assert!(dry_plain.contains("would carry unsaved edits onto target\n"));
        assert!(dry_plain.contains(expected_dry));
        assert!(dry_plain.contains("warning: would discard unsaved edits into snapshot "));
    }
}

#[test]
fn render_switch_output_json_never_emits_ansi_even_with_colored_style() {
    let op = fake_object_id(0xee);
    let report = CheckoutReport::default();
    let mut plan = base_plan(b"json test");
    plan.carried_edits = true;
    plan.conflicts = vec![b"conflict.txt".to_vec()];
    plan.orphaned = Some(OrphanedSnapshot {
        change_id: ChangeId([0x77; 16]),
        revision: fake_object_id(0x88),
    });

    let json_plain = render_switch_output("switch", &plan, &op, &report, true, Style::plain());
    let json_colored = render_switch_output("switch", &plan, &op, &report, true, Style::colored());
    assert!(!json_colored.contains('\x1b'));
    assert_eq!(json_colored, json_plain);
}
