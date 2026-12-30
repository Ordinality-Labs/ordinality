//! Integration tests for `ord switch` dirty working-copy guard, `--carry`,
//! `--discard`, conflict surfacing, `--dry-run`, and `ordinality.cli.v1` JSON
//! fields.

use std::fs;
use std::process::Output;

use pqvcs_cli::head::{self, LocalHead};
use pqvcs_cli::repo::{LockMode, Repo};

use pqvcs_cli_test_support::git::{ok_ord_in_process, run_ord_in_process};
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

fn run_ord(ord: &OrdHarness, args: &[&str]) -> Output {
    run_ord_in_process(ord, args)
}

fn read_local_head(ord: &OrdHarness) -> Option<LocalHead> {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    head::read(&repo).unwrap()
}

#[test]
fn dirty_switch_is_guarded_without_mutating_state_and_supports_carry_and_discard() {
    let ord = OrdHarness::shared("switch-dirty-guard-carry-discard");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("notes.txt"), b"base\n").unwrap();
    fs::write(ord.work().join("shared.txt"), b"line1\nline2\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "base"]);

    // Create divergent branch `other`.
    ok_ord_in_process(&ord, &["switch", "-c", "other"]);
    fs::write(ord.work().join("other.txt"), b"from other\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "other commit"]);
    ok_ord_in_process(&ord, &["switch", "main"]);

    // Make unsaved edit on `main`.
    fs::write(ord.work().join("notes.txt"), b"unsaved draft\n").unwrap();
    let oplog_before = fs::read(ord.work().join(".ord/oplog")).unwrap();
    let head_before = fs::read(ord.work().join(".ord/head")).unwrap();
    let graph_path = ord.work().join(".ord/commit-graph.cache");
    let graph_before = fs::read(&graph_path).unwrap();

    // Default `ord switch other`, `ord switch -c feat`, `ord switch --detach`, and `--force` all refuse
    // without mutating `.ord/oplog`, `.ord/head`, `.ord/commit-graph.cache`, or disk files.
    for args in [
        &["switch", "other"][..],
        &["switch", "-c", "feat"][..],
        &["switch", "--detach"][..],
        &["switch", "--force", "other"][..],
        &["switch", "other", "--dry-run"][..],
    ] {
        let out = run_ord(&ord, args);
        assert_eq!(out.status.code(), Some(1), "expected refusal for {args:?}");
        let err = stderr(&out);
        assert!(err.contains("ord save"), "{args:?}: {err}");
        assert!(err.contains("ord stash push"), "{args:?}: {err}");
        assert!(err.contains("--carry"), "{args:?}: {err}");
        assert!(err.contains("--discard"), "{args:?}: {err}");
        assert_eq!(
            fs::read_to_string(ord.work().join("notes.txt")).unwrap(),
            "unsaved draft\n"
        );
        assert_eq!(
            fs::read(ord.work().join(".ord/oplog")).unwrap(),
            oplog_before
        );
        assert_eq!(fs::read(ord.work().join(".ord/head")).unwrap(), head_before);
        assert_eq!(fs::read(&graph_path).unwrap(), graph_before);
    }

    // Corrupting or deleting `.ord/commit-graph.cache` still refuses dirty switch cleanly
    // without writing or repairing `.ord/` on the refused command.
    fs::write(&graph_path, b"corrupt-commit-graph").unwrap();
    let corrupt_refused = run_ord(&ord, &["switch", "other"]);
    assert_eq!(corrupt_refused.status.code(), Some(1));
    assert_eq!(fs::read(&graph_path).unwrap(), b"corrupt-commit-graph");
    assert_eq!(
        fs::read(ord.work().join(".ord/oplog")).unwrap(),
        oplog_before
    );
    fs::remove_file(&graph_path).unwrap();
    let missing_refused = run_ord(&ord, &["switch", "other"]);
    assert_eq!(missing_refused.status.code(), Some(1));
    assert!(!graph_path.exists());
    assert_eq!(
        fs::read(ord.work().join(".ord/oplog")).unwrap(),
        oplog_before
    );

    // Dry-run JSON error envelope on dirty switch refusal.
    let dry_err_json = run_ord(&ord, &["switch", "other", "--dry-run", "--json"]);
    assert_eq!(dry_err_json.status.code(), Some(1));
    assert!(stderr(&dry_err_json).contains("\"ok\":false"));
    assert!(stderr(&dry_err_json).contains("\"kind\":\"switch_error\""));

    // Already-snapshotted unsaved edits (after `ord status`) are still guarded.
    ok_ord_in_process(&ord, &["status"]);
    let oplog_after_status = fs::read(ord.work().join(".ord/oplog")).unwrap();
    let still_refused = run_ord(&ord, &["switch", "-c", "feat"]);
    assert_eq!(still_refused.status.code(), Some(1));
    assert!(stderr(&still_refused).contains("ord switch -c feat --carry"));
    assert_eq!(
        fs::read(ord.work().join(".ord/oplog")).unwrap(),
        oplog_after_status
    );

    // Dry-run `--carry` and `--discard` preview without mutating state.
    let dry_carry = stdout(&ok_ord_in_process(
        &ord,
        &["switch", "other", "--carry", "--dry-run"],
    ));
    assert!(
        dry_carry.contains("would switch to branch other"),
        "{dry_carry}"
    );
    assert!(
        dry_carry.contains("would carry unsaved edits"),
        "{dry_carry}"
    );

    let dry_carry_json = stdout(&ok_ord_in_process(
        &ord,
        &["switch", "other", "--carry", "--dry-run", "--json"],
    ));
    assert!(
        dry_carry_json.contains("\"carried_edits\":true"),
        "{dry_carry_json}"
    );
    assert!(
        dry_carry_json.contains("\"orphaned_change_id\":null"),
        "{dry_carry_json}"
    );
    assert!(
        dry_carry_json.contains("\"conflicts\":[]"),
        "{dry_carry_json}"
    );

    let dry_discard = stdout(&ok_ord_in_process(
        &ord,
        &["switch", "other", "--discard", "--dry-run"],
    ));
    assert!(
        dry_discard.contains("would discard unsaved edits"),
        "{dry_discard}"
    );
    assert!(dry_discard.contains("ord restore --from "), "{dry_discard}");
    assert!(dry_discard.contains("ord undo"), "{dry_discard}");

    let dry_discard_json = stdout(&ok_ord_in_process(
        &ord,
        &["switch", "other", "--discard", "--dry-run", "--json"],
    ));
    assert!(
        dry_discard_json.contains("\"carried_edits\":false"),
        "{dry_discard_json}"
    );
    assert!(
        !dry_discard_json.contains("\"orphaned_change_id\":null"),
        "{dry_discard_json}"
    );
    assert!(
        !dry_discard_json.contains("\"orphaned_revision\":null"),
        "{dry_discard_json}"
    );
    assert_eq!(
        fs::read(ord.work().join(".ord/oplog")).unwrap(),
        oplog_after_status
    );
    assert_eq!(fs::read(ord.work().join(".ord/head")).unwrap(), head_before);

    // `ord switch -c feat --carry` creates `feat` at `@-` and preserves unsaved edits on disk.
    let create_carry = stdout(&ok_ord_in_process(
        &ord,
        &["switch", "-c", "feat", "--carry", "--json"],
    ));
    assert!(
        create_carry.contains("\"created_branch\":true"),
        "{create_carry}"
    );
    assert!(
        create_carry.contains("\"carried_edits\":true"),
        "{create_carry}"
    );
    assert!(
        create_carry.contains("\"orphaned_change_id\":null"),
        "{create_carry}"
    );
    assert!(create_carry.contains("\"conflicts\":[]"), "{create_carry}");
    assert_eq!(
        fs::read_to_string(ord.work().join("notes.txt")).unwrap(),
        "unsaved draft\n"
    );
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"feat".to_vec()))
    );

    // Non-conflicting `--carry` onto divergent branch `other` merges cleanly.
    let carry_other = stdout(&ok_ord_in_process(&ord, &["switch", "other", "--carry"]));
    assert!(
        carry_other.contains("switched to branch other"),
        "{carry_other}"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("notes.txt")).unwrap(),
        "unsaved draft\n"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("other.txt")).unwrap(),
        "from other\n"
    );

    // Undo restores `feat` with unsaved edits intact.
    ok_ord_in_process(&ord, &["undo"]);
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"feat".to_vec()))
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("notes.txt")).unwrap(),
        "unsaved draft\n"
    );

    // `--discard` switches cleanly, prints orphan warning + recovery hints, and allows recovery via `ord restore --from`.
    let discard_out = stdout(&ok_ord_in_process(&ord, &["switch", "other", "--discard"]));
    assert!(
        discard_out.contains("switched to branch other"),
        "{discard_out}"
    );
    assert!(
        discard_out.contains("warning: discarded unsaved edits"),
        "{discard_out}"
    );
    assert!(discard_out.contains("ord undo"), "{discard_out}");
    assert!(discard_out.contains("ord restore --from "), "{discard_out}");
    assert_eq!(
        fs::read_to_string(ord.work().join("notes.txt")).unwrap(),
        "base\n"
    );

    // Extract the orphaned Change ID prefix from the recovery hint and recover with `ord restore --from`.
    let orphan_id = discard_out
        .split("ord restore --from ")
        .nth(1)
        .and_then(|s| s.split('\'').next())
        .expect("recovery hint should contain change id");
    ok_ord_in_process(&ord, &["restore", "--from", orphan_id, "notes.txt"]);
    assert_eq!(
        fs::read_to_string(ord.work().join("notes.txt")).unwrap(),
        "unsaved draft\n"
    );

    // `--discard --json` reports `orphaned_change_id` and `orphaned_revision`.
    let discard_json = stdout(&ok_ord_in_process(
        &ord,
        &["switch", "main", "--discard", "--json"],
    ));
    assert!(
        discard_json.contains("\"carried_edits\":false"),
        "{discard_json}"
    );
    assert!(
        !discard_json.contains("\"orphaned_change_id\":null"),
        "{discard_json}"
    );
    assert!(
        !discard_json.contains("\"orphaned_revision\":null"),
        "{discard_json}"
    );
    assert!(discard_json.contains("\"conflicts\":[]"), "{discard_json}");

    // Clean switch emits `carried_edits:false`, null orphan fields, and empty conflicts.
    let clean_json = stdout(&ok_ord_in_process(&ord, &["switch", "other", "--json"]));
    assert!(
        clean_json.contains("\"carried_edits\":false"),
        "{clean_json}"
    );
    assert!(
        clean_json.contains("\"orphaned_change_id\":null"),
        "{clean_json}"
    );
    assert!(
        clean_json.contains("\"orphaned_revision\":null"),
        "{clean_json}"
    );
    assert!(clean_json.contains("\"conflicts\":[]"), "{clean_json}");

    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn switch_carry_surfaces_conflicts_in_resolve_dry_run_and_json() {
    let ord = OrdHarness::shared("switch-carry-conflicts");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("conflict.txt"), b"base\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "base"]);

    ok_ord_in_process(&ord, &["switch", "-c", "other"]);
    fs::write(ord.work().join("conflict.txt"), b"other side\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "other change"]);
    ok_ord_in_process(&ord, &["switch", "main"]);

    // Conflicting unsaved edit on `main`.
    fs::write(ord.work().join("conflict.txt"), b"local unsaved\n").unwrap();

    // Dry-run `--carry` reports the conflict in both human and JSON output without mutating.
    let dry_human = stdout(&ok_ord_in_process(
        &ord,
        &["switch", "other", "--carry", "--dry-run"],
    ));
    assert!(dry_human.contains("would create 1 conflict"), "{dry_human}");
    let dry_json = stdout(&ok_ord_in_process(
        &ord,
        &["switch", "other", "--carry", "--dry-run", "--json"],
    ));
    assert!(dry_json.contains("\"carried_edits\":true"), "{dry_json}");
    assert!(
        dry_json.contains("\"conflicts\":[\"conflict.txt\"]"),
        "{dry_json}"
    );

    // Live `--carry` records the conflict and surfaces it in `ord resolve --list`.
    let live_json = stdout(&ok_ord_in_process(
        &ord,
        &["switch", "other", "--carry", "--json"],
    ));
    assert!(live_json.contains("\"carried_edits\":true"), "{live_json}");
    assert!(
        live_json.contains("\"conflicts\":[\"conflict.txt\"]"),
        "{live_json}"
    );

    let resolve_list = stdout(&ok_ord_in_process(&ord, &["resolve", "--list"]));
    assert!(resolve_list.contains("conflict.txt"), "{resolve_list}");

    // Undo cleanly reverses the conflicted carry switch.
    ok_ord_in_process(&ord, &["undo"]);
    assert_eq!(
        fs::read_to_string(ord.work().join("conflict.txt")).unwrap(),
        "local unsaved\n"
    );
    assert_eq!(
        read_local_head(&ord),
        Some(LocalHead::Attached(b"main".to_vec()))
    );

    ok_ord_in_process(&ord, &["verify"]);
}
