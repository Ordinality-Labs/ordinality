//! Unit tests for semantic styling of `ord stash` mutation formatters.

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId};

use super::format::{
    format_apply_or_pop, format_apply_or_pop_dry_run_conflicts, format_clear_done,
    format_clear_dry_run, format_clear_empty, format_drop_corrupt_legacy, format_drop_dry_run,
    format_drop_legacy, format_drop_signed,
};
use super::ActiveStash;
use crate::commands::log::{hex_prefix, prefix, CHANGE_PREFIX, HEX_PREFIX};
use crate::commands::shelve_store::ShelfManifest;
use crate::commands::stash_ops::{DropTarget, ResolvedStash};
use crate::term::{strip_ansi, Style};

fn fake_object_id(seed: &[u8]) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, seed)
}

fn fake_signed_stash(index: usize, name: Option<&str>, message: &str) -> ResolvedStash {
    let rev = fake_object_id(b"stash-rev");
    let tree = fake_object_id(b"stash-tree");
    let base_tree = fake_object_id(b"base-tree");
    let change = Change {
        id: ChangeId([0xab; 16]),
        parents: Vec::new(),
        predecessors: Vec::new(),
        tree,
        description: message.as_bytes().to_vec(),
        time: 1_700_000_000_000,
    };
    ResolvedStash::Signed {
        index,
        entry: ActiveStash {
            op_id: fake_object_id(b"stash-op"),
            revision: rev,
        },
        name: name.map(str::to_owned),
        message: message.to_owned(),
        change,
        base_tree,
    }
}

fn fake_legacy_stash(name: &str, message: Option<&str>) -> ResolvedStash {
    ResolvedStash::Legacy(ShelfManifest {
        name: name.to_owned(),
        message: message.map(str::to_owned),
        created_at: 1_700_000_000_000,
        base_tree: fake_object_id(b"legacy-base"),
        shelf_tree: fake_object_id(b"legacy-tree"),
        paths: None,
    })
}

fn assert_style_parity(plain: &str, colored: &str, expected_plain: &str) {
    assert_eq!(plain, expected_plain);
    assert!(
        !plain.contains('\x1b'),
        "plain output must contain zero ANSI escape bytes: {plain:?}"
    );
    assert!(
        colored.contains("\x1b["),
        "colored output must contain ANSI styling: {colored:?}"
    );
    assert_eq!(strip_ansi(colored), plain);
}

#[test]
fn apply_or_pop_signed_named_and_unnamed_parity() {
    let signed = fake_signed_stash(0, Some("wip-auth"), "save work");
    let change_short = prefix(&ChangeId([0xab; 16]).render(), CHANGE_PREFIX).to_owned();
    let rev_short = hex_prefix(fake_object_id(b"stash-rev").digest(), HEX_PREFIX);

    let plain = format_apply_or_pop(&signed, true, true, 0, Style::plain());
    let colored = format_apply_or_pop(&signed, true, true, 0, Style::colored());
    let expected =
        format!("popped stash@{{0}} ({change_short} {rev_short}) [wip-auth]: save work\n");
    assert_style_parity(&plain, &colored, &expected);
    assert!(colored.contains(&Style::colored().branch_badge("stash@{0}")));
    assert!(colored.contains(&Style::colored().change_id_unique(&change_short)));
    assert!(colored.contains(&Style::colored().revision_id_unique(&rev_short)));
    assert!(colored.contains(&Style::colored().branch_badge("wip-auth")));

    let unnamed = fake_signed_stash(2, None, "");
    let plain_apply = format_apply_or_pop(&unnamed, false, false, 0, Style::plain());
    let colored_apply = format_apply_or_pop(&unnamed, false, false, 0, Style::colored());
    let expected_apply = format!("applied stash@{{2}} ({change_short} {rev_short})\n");
    assert_style_parity(&plain_apply, &colored_apply, &expected_apply);
}

#[test]
fn apply_or_pop_conflicts_and_kept_notice_parity() {
    let signed = fake_signed_stash(1, Some("feat"), "");
    let change_short = prefix(&ChangeId([0xab; 16]).render(), CHANGE_PREFIX).to_owned();
    let rev_short = hex_prefix(fake_object_id(b"stash-rev").digest(), HEX_PREFIX);

    // Pop with conflicts keeps the stash (should_drop = false, drop_after = true).
    let plain = format_apply_or_pop(&signed, false, true, 2, Style::plain());
    let colored = format_apply_or_pop(&signed, false, true, 2, Style::colored());
    let expected = format!(
        "applied stash@{{1}} ({change_short} {rev_short}) [feat]\n\
         2 conflicted paths; run 'ord resolve --list' to inspect\n\
         kept stash@{{1}} (feat) due to conflicts\n"
    );
    assert_style_parity(&plain, &colored, &expected);
    assert!(colored.contains(&Style::colored().conflict("2 conflicted paths")));
    assert!(colored.contains(&Style::colored().warning("kept stash@{1} (feat) due to conflicts")));

    // Apply with 1 conflict omits the kept notice.
    let plain_one = format_apply_or_pop(&signed, false, false, 1, Style::plain());
    let colored_one = format_apply_or_pop(&signed, false, false, 1, Style::colored());
    let expected_one = format!(
        "applied stash@{{1}} ({change_short} {rev_short}) [feat]\n\
         1 conflicted path; run 'ord resolve --list' to inspect\n"
    );
    assert_style_parity(&plain_one, &colored_one, &expected_one);
    assert!(colored_one.contains(&Style::colored().conflict("1 conflicted path")));
}

#[test]
fn apply_or_pop_escapes_control_bytes_in_names_and_messages() {
    let signed = fake_signed_stash(0, Some("bad\x1b[31mname"), "msg\x1b[32mtext\nline");
    let plain = format_apply_or_pop(&signed, false, true, 1, Style::plain());
    let colored = format_apply_or_pop(&signed, false, true, 1, Style::colored());
    assert!(!plain.contains('\x1b'));
    assert!(plain.contains("bad\\x1b[31mname"));
    assert!(plain.contains("msg\\x1b[32mtext\\x0aline"));
    assert_eq!(strip_ansi(&colored), plain);

    let legacy = fake_legacy_stash("shelf\x1b[31mx", Some("note\x1b[33my"));
    let plain_legacy = format_apply_or_pop(&legacy, true, true, 0, Style::plain());
    let colored_legacy = format_apply_or_pop(&legacy, true, true, 0, Style::colored());
    assert_style_parity(
        &plain_legacy,
        &colored_legacy,
        "popped shelf shelf\\x1b[31mx: note\\x1b[33my\n",
    );
}

#[test]
fn apply_or_pop_dry_run_conflicts_parity() {
    assert_eq!(format_apply_or_pop_dry_run_conflicts(0, Style::plain()), "");
    assert_eq!(
        format_apply_or_pop_dry_run_conflicts(0, Style::colored()),
        ""
    );

    let plain_one = format_apply_or_pop_dry_run_conflicts(1, Style::plain());
    let colored_one = format_apply_or_pop_dry_run_conflicts(1, Style::colored());
    assert_style_parity(&plain_one, &colored_one, "would create 1 conflict\n");
    assert!(colored_one.contains(&Style::colored().conflict("would create 1 conflict")));

    let plain_many = format_apply_or_pop_dry_run_conflicts(3, Style::plain());
    let colored_many = format_apply_or_pop_dry_run_conflicts(3, Style::colored());
    assert_style_parity(&plain_many, &colored_many, "would create 3 conflicts\n");
}

#[test]
fn drop_stash_normal_and_dry_run_parity() {
    // Signed normal
    let plain = format_drop_signed(0, "deadbeef1234", Style::plain());
    let colored = format_drop_signed(0, "deadbeef1234", Style::colored());
    assert_style_parity(&plain, &colored, "dropped stash@{0} (deadbeef1234)\n");
    assert!(colored.contains(&Style::colored().branch_badge("stash@{0}")));
    assert!(colored.contains(&Style::colored().revision_id_unique("deadbeef1234")));

    // Legacy normal with control bytes
    let plain_leg = format_drop_legacy("old\x1bshelf", Style::plain());
    let colored_leg = format_drop_legacy("old\x1bshelf", Style::colored());
    assert_style_parity(&plain_leg, &colored_leg, "dropped shelf old\\x1bshelf\n");

    // Corrupt legacy normal with control bytes
    let plain_corrupt = format_drop_corrupt_legacy("bad\x1bshelf", Style::plain());
    let colored_corrupt = format_drop_corrupt_legacy("bad\x1bshelf", Style::colored());
    assert_style_parity(
        &plain_corrupt,
        &colored_corrupt,
        "dropped corrupt legacy shelf bad\\x1bshelf\n",
    );
    assert!(
        colored_corrupt.contains(&Style::colored().warning("corrupt legacy shelf bad\\x1bshelf"))
    );

    // Dry-run targets
    let signed_named = DropTarget::Resolved(Box::new(fake_signed_stash(1, Some("wip\x1b"), "")));
    let plain_dr = format_drop_dry_run(&signed_named, Style::plain());
    let colored_dr = format_drop_dry_run(&signed_named, Style::colored());
    assert_style_parity(&plain_dr, &colored_dr, "would drop stash@{1} (wip\\x1b)\n");
    assert!(colored_dr.contains(&Style::colored().header("would drop")));
    assert!(colored_dr.contains(&Style::colored().branch_badge("stash@{1}")));

    let signed_unnamed = DropTarget::Resolved(Box::new(fake_signed_stash(0, None, "")));
    assert_style_parity(
        &format_drop_dry_run(&signed_unnamed, Style::plain()),
        &format_drop_dry_run(&signed_unnamed, Style::colored()),
        "would drop stash@{0}\n",
    );

    let legacy_target = DropTarget::Resolved(Box::new(fake_legacy_stash("leg\x1b", None)));
    assert_style_parity(
        &format_drop_dry_run(&legacy_target, Style::plain()),
        &format_drop_dry_run(&legacy_target, Style::colored()),
        "would drop shelf leg\\x1b\n",
    );

    let corrupt_target = DropTarget::CorruptLegacyShelf("broken\x1b".to_owned());
    let plain_corrupt_dr = format_drop_dry_run(&corrupt_target, Style::plain());
    let colored_corrupt_dr = format_drop_dry_run(&corrupt_target, Style::colored());
    assert_style_parity(
        &plain_corrupt_dr,
        &colored_corrupt_dr,
        "would drop corrupt legacy shelf broken\\x1b\n",
    );
    assert!(
        colored_corrupt_dr.contains(&Style::colored().warning("corrupt legacy shelf broken\\x1b"))
    );
}

#[test]
fn clear_stashes_normal_and_dry_run_parity() {
    let plain_empty = format_clear_empty(Style::plain());
    let colored_empty = format_clear_empty(Style::colored());
    assert_style_parity(&plain_empty, &colored_empty, "no stashes to clear\n");
    assert!(colored_empty.contains(&Style::colored().dim("no stashes to clear")));

    let plain_one = format_clear_done(1, Style::plain());
    let colored_one = format_clear_done(1, Style::colored());
    assert_style_parity(&plain_one, &colored_one, "cleared 1 stash\n");
    assert!(colored_one.contains(&Style::colored().ok("cleared")));

    let plain_many = format_clear_done(3, Style::plain());
    let colored_many = format_clear_done(3, Style::colored());
    assert_style_parity(&plain_many, &colored_many, "cleared 3 stashes\n");

    let plain_dr_one = format_clear_dry_run(1, Style::plain());
    let colored_dr_one = format_clear_dry_run(1, Style::colored());
    assert_style_parity(&plain_dr_one, &colored_dr_one, "would clear 1 stash\n");
    assert!(colored_dr_one.contains(&Style::colored().header("would clear 1 stash")));

    let plain_dr_zero = format_clear_dry_run(0, Style::plain());
    let colored_dr_zero = format_clear_dry_run(0, Style::colored());
    assert_style_parity(&plain_dr_zero, &colored_dr_zero, "would clear 0 stashes\n");
}
