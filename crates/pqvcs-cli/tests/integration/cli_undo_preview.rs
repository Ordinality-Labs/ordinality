//! CLI integration tests for `--stat` and `--patch` previews and live path/branch
//! summaries on `ord undo` and `ord redo`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;

use pqvcs_cli::term::strip_ansi;
use pqvcs_cli_test_support::OrdHarness;

fn write_work(ord: &OrdHarness, rel: &str, content: &[u8]) {
    let path = ord.work().join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

#[test]
fn undo_and_redo_stat_patch_previews_and_unchanged_json_payloads() {
    let ord = OrdHarness::shared("undo-redo-stat-patch-json");
    assert!(ord.run_in_process(["init"]).status.success());
    write_work(&ord, "a.txt", b"v1\n");
    assert!(ord.run_in_process(["save", "-m", "first"]).status.success());
    write_work(&ord, "a.txt", b"v2\n");
    write_work(&ord, "b.txt", b"added\n");
    assert!(ord.run_in_process(["status"]).status.success());

    // Dry-run --stat -p in plain and colored modes.
    let undo_dry_plain = String::from_utf8(
        ord.run_in_process(["--color=never", "undo", "-n", "--stat", "-p"])
            .stdout,
    )
    .unwrap();
    let undo_dry_color = String::from_utf8(
        ord.run_in_process(["--color=always", "undo", "-n", "--stat", "-p"])
            .stdout,
    )
    .unwrap();
    assert!(!undo_dry_plain.contains('\x1b') && undo_dry_color.contains("\x1b["));
    assert_eq!(strip_ansi(&undo_dry_color), undo_dry_plain);
    assert!(
        undo_dry_plain.contains("2 files changed"),
        "{undo_dry_plain}"
    );
    assert!(
        undo_dry_plain.contains("diff --ord a/a.txt b/a.txt"),
        "{undo_dry_plain}"
    );
    assert!(undo_dry_plain.contains("-v2\n") && undo_dry_plain.contains("+v1\n"));

    // Dry-run --json payload must be identical with and without --stat -p.
    let undo_dry_json_base =
        String::from_utf8(ord.run_in_process(["--json", "undo", "-n"]).stdout).unwrap();
    let undo_dry_json_flags = String::from_utf8(
        ord.run_in_process(["--json", "undo", "-n", "--stat", "-p"])
            .stdout,
    )
    .unwrap();
    assert_eq!(undo_dry_json_flags, undo_dry_json_base);

    // Live undo with --stat --patch prints paths, stat, and patch.
    let undo_live = ord.run_in_process(["--color=never", "undo", "--stat", "--patch"]);
    assert_eq!(undo_live.status.code(), Some(0));
    let undo_live_text = String::from_utf8(undo_live.stdout).unwrap();
    assert!(
        undo_live_text.contains("written a.txt\n"),
        "{undo_live_text}"
    );
    assert!(
        undo_live_text.contains("removed b.txt\n"),
        "{undo_live_text}"
    );
    assert!(
        undo_live_text.contains("2 files changed"),
        "{undo_live_text}"
    );
    assert!(
        undo_live_text.contains("diff --ord a/a.txt b/a.txt"),
        "{undo_live_text}"
    );

    // Redo dry-run --stat -p in plain and colored modes, plus unchanged JSON.
    let redo_dry_plain = String::from_utf8(
        ord.run_in_process(["--color=never", "redo", "-n", "--stat", "-p"])
            .stdout,
    )
    .unwrap();
    let redo_dry_color = String::from_utf8(
        ord.run_in_process(["--color=always", "redo", "-n", "--stat", "-p"])
            .stdout,
    )
    .unwrap();
    assert!(!redo_dry_plain.contains('\x1b') && redo_dry_color.contains("\x1b["));
    assert_eq!(strip_ansi(&redo_dry_color), redo_dry_plain);
    assert!(
        redo_dry_plain.contains("2 files changed"),
        "{redo_dry_plain}"
    );
    assert!(redo_dry_plain.contains("-v1\n") && redo_dry_plain.contains("+v2\n"));

    let redo_dry_json_base =
        String::from_utf8(ord.run_in_process(["--json", "redo", "-n"]).stdout).unwrap();
    let redo_dry_json_flags = String::from_utf8(
        ord.run_in_process(["--json", "redo", "-n", "--stat", "-p"])
            .stdout,
    )
    .unwrap();
    assert_eq!(redo_dry_json_flags, redo_dry_json_base);

    // Live redo with --stat --patch --json keeps REDO_JSON_SCHEMA payload unchanged.
    let redo_json = ord.run_in_process(["--json", "redo", "--stat", "--patch"]);
    assert_eq!(redo_json.status.code(), Some(0));
    let redo_json_text = String::from_utf8(redo_json.stdout).unwrap();
    assert!(redo_json_text.contains("\"schema\":\"pqvcs/redo/v1\""));
    assert!(!redo_json_text.contains("\"patch\""));
    assert!(!redo_json_text.contains("\"stat\""));
}

#[test]
fn undo_revision_and_selective_support_stat_and_patch_previews() {
    let ord = OrdHarness::shared("undo-revision-selective-stat-patch");
    assert!(ord.run_in_process(["init"]).status.success());
    write_work(&ord, "f.txt", b"one\n");
    assert!(ord.run_in_process(["save", "-m", "r1"]).status.success());
    write_work(&ord, "f.txt", b"two\n");
    assert!(ord.run_in_process(["save", "-m", "r2"]).status.success());

    // `ord undo --revision @- -n --stat -p`
    let rev_dry = ord.run_in_process(["--color=never", "undo", "-r", "@-", "-n", "--stat", "-p"]);
    assert_eq!(
        rev_dry.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&rev_dry.stderr)
    );
    let rev_text = String::from_utf8(rev_dry.stdout).unwrap();
    assert!(rev_text.contains("1 file changed"), "{rev_text}");
    assert!(
        rev_text.contains("diff --ord a/f.txt b/f.txt"),
        "{rev_text}"
    );
    assert!(rev_text.contains("-two\n") && rev_text.contains("+one\n"));

    // Create a snapshot operation that adds g.txt and inspect it with `--op <OP> --selective`.
    write_work(&ord, "g.txt", b"extra\n");
    assert!(ord.run_in_process(["status"]).status.success());
    let log_json = String::from_utf8(
        ord.run_in_process(["--json", "op", "log", "-n", "1"])
            .stdout,
    )
    .unwrap();
    let op_id = log_json
        .split("\"op_id\":\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("op_id in op log json");

    let sel_dry = ord.run_in_process([
        "--color=never",
        "undo",
        "--op",
        op_id,
        "--selective",
        "-n",
        "--stat",
        "-p",
    ]);
    assert_eq!(
        sel_dry.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&sel_dry.stderr)
    );
    let sel_text = String::from_utf8(sel_dry.stdout).unwrap();
    assert!(sel_text.contains("1 file changed"), "{sel_text}");
    assert!(
        sel_text.contains("diff --ord a/g.txt b/g.txt"),
        "{sel_text}"
    );
    assert!(sel_text.contains("-extra\n"), "{sel_text}");
}

#[test]
fn live_undo_prints_branch_deltas_when_branches_change() {
    let ord = OrdHarness::shared("undo-live-branch-deltas");
    assert!(ord.run_in_process(["init"]).status.success());
    write_work(&ord, "a.txt", b"v1\n");
    assert!(ord.run_in_process(["save", "-m", "first"]).status.success());
    assert!(ord
        .run_in_process(["branch", "create", "feature-x"])
        .status
        .success());

    let undo_out = ord.run_in_process(["--color=never", "undo"]);
    assert_eq!(undo_out.status.code(), Some(0));
    let undo_text = String::from_utf8(undo_out.stdout).unwrap();
    assert!(undo_text.contains("branches (1):"), "{undo_text}");
    assert!(undo_text.contains("deleted feature-x"), "{undo_text}");

    let redo_out = ord.run_in_process(["--color=never", "redo"]);
    assert_eq!(redo_out.status.code(), Some(0));
    let redo_text = String::from_utf8(redo_out.stdout).unwrap();
    assert!(redo_text.contains("branches (1):"), "{redo_text}");
    assert!(redo_text.contains("added   feature-x"), "{redo_text}");
}
