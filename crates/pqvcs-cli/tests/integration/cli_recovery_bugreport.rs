//! End-to-end integration tests for:
//! - `ord op restore <OP> [--dry-run] [--force]`
//! - `ord undo --op <OP> --selective [--dry-run] [--yes] [--force]`
//! - `ord verify` recovery hints and `ord verify --repair [--dry-run] [--yes]`
//! - `ord bugreport [--output <PATH>] [--json]`

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;
use std::path::Path;

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli_test_support::{OrdHarness, TestDir};
use pqvcs_kernel::record::op_type;

fn stdout(out: &std::process::Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

fn ok(out: std::process::Output, context: &str) -> String {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{context} failed:\nstdout:\n{}\nstderr:\n{}",
        stdout(&out),
        stderr(&out),
    );
    stdout(&out)
}

fn inspect_ops(ord: &OrdHarness) -> Vec<pqvcs_cli::ops::IndexedOp> {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    idx.ops().to_vec()
}

fn short_op_id(op: &pqvcs_cli::ops::IndexedOp) -> String {
    hex::encode(op.op_id.digest())[..12].to_owned()
}

fn find_first_object_file(objects_dir: &Path) -> Option<std::path::PathBuf> {
    let mut stack = vec![objects_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                return Some(path);
            }
        }
    }
    None
}

#[test]
fn op_restore_dry_run_is_read_only_and_restore_appends_verified_forward_op() {
    let ord = OrdHarness::shared("op-restore-e2e");
    ok(ord.run_in_process(["init", "--no-git"]), "init");

    fs::write(ord.work().join("a.txt"), b"alpha\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "add a"]), "save a");
    let ops_after_a = inspect_ops(&ord);
    let save_a = ops_after_a
        .iter()
        .rev()
        .find(|op| op.op_type == op_type::SAVE)
        .unwrap()
        .clone();
    let save_a_id = short_op_id(&save_a);

    fs::write(ord.work().join("b.txt"), b"beta\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "add b"]), "save b");
    let oplog_before = fs::read(ord.work().join(".ord/oplog")).unwrap();

    // Dry-run must preview changes without mutating `.ord` or working copy.
    let preview = ok(
        ord.run_in_process(["op", "restore", &save_a_id, "--dry-run"]),
        "op restore --dry-run",
    );
    assert!(preview.contains("would restore operation"), "{preview}");
    assert!(preview.contains("remove b.txt"), "{preview}");
    assert!(ord.work().join("b.txt").exists());
    assert_eq!(
        fs::read(ord.work().join(".ord/oplog")).unwrap(),
        oplog_before
    );

    // Real restore appends a signed forward OP_RESTORE and restores target.output_view.
    let restored = ok(
        ord.run_in_process(["op", "restore", &save_a_id, "--yes"]),
        "op restore",
    );
    assert!(restored.contains("restored operation"), "{restored}");
    assert_eq!(fs::read(ord.work().join("a.txt")).unwrap(), b"alpha\n");
    assert!(!ord.work().join("b.txt").exists());

    // Offline verification passes and prior operations remain intact in `ord op log`.
    ok(ord.run_in_process(["verify"]), "verify after op restore");
    let op_log = ok(ord.run_in_process(["op", "log"]), "op log after op restore");
    assert!(op_log.contains("op restore"), "{op_log}");
    assert!(op_log.contains(&save_a_id), "{op_log}");

    let ops_after_restore = inspect_ops(&ord);
    assert!(ops_after_restore.len() > ops_after_a.len());
    let latest = ops_after_restore.last().unwrap();
    assert_eq!(latest.op_type, op_type::OP_RESTORE);
    assert_eq!(latest.output_view, save_a.output_view);
    assert_eq!(latest.second_input.as_ref(), Some(&save_a.op_id));
    // Prior operations must not be marked undone.
    assert!(ops_after_restore.iter().all(|op| !op.undone));

    let show_latest = ok(ord.run_in_process(["op", "show", "@"]), "op show @");
    assert!(show_latest.contains("op restore"), "{show_latest}");
    assert!(show_latest.contains("restored op:"), "{show_latest}");
}

#[test]
fn op_restore_json_emits_envelope_for_dry_run_and_apply_with_branch_deltas() {
    let ord = OrdHarness::shared("op-restore-json");
    ok(ord.run_in_process(["init", "--no-git"]), "init");

    fs::write(ord.work().join("a.txt"), b"alpha\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "add a"]), "save a");
    let save_a = inspect_ops(&ord)
        .into_iter()
        .rev()
        .find(|op| op.op_type == op_type::SAVE)
        .unwrap();
    let save_a_id = short_op_id(&save_a);

    // Advance working copy and create a branch after save_a so restoring save_a
    // produces both working-copy file diffs and a branch delta.
    fs::write(ord.work().join("b.txt"), b"beta\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "add b"]), "save b");
    ok(
        ord.run_in_process(["branch", "create", "feat"]),
        "branch create feat",
    );
    let oplog_before = fs::read(ord.work().join(".ord/oplog")).unwrap();

    let dry_out = ok(
        ord.run_in_process(["--json", "op", "restore", &save_a_id, "--dry-run"]),
        "op restore --dry-run --json",
    );
    assert!(
        dry_out.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"op restore\",\"ok\":true,\"data\":{"
        ),
        "{dry_out}"
    );
    for expected in [
        "\"dry_run\":true",
        "\"op_id\":null",
        &format!("\"target_op_id\":\"{}\"", save_a.op_id.render()),
        "\"target_op_type\":\"save\"",
        "\"action\":\"remove\",\"path\":\"b.txt\"",
        "\"working_copy_summary\":{\"total\":1,\"revert\":0,\"remove\":1,\"restore\":0}",
        "\"name\":\"feat\",\"status\":\"deleted\"",
    ] {
        assert!(
            dry_out.contains(expected),
            "missing {expected} in dry-run JSON: {dry_out}"
        );
    }
    assert!(dry_out.ends_with("}}\n"), "{dry_out}");
    // Dry-run must not mutate `.ord/oplog` or working copy.
    assert!(ord.work().join("b.txt").exists());
    assert_eq!(
        fs::read(ord.work().join(".ord/oplog")).unwrap(),
        oplog_before
    );

    let apply_out = ok(
        ord.run_in_process(["--json", "op", "restore", &save_a_id, "--yes"]),
        "op restore --json",
    );
    assert!(
        apply_out.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"op restore\",\"ok\":true,\"data\":{"
        ),
        "{apply_out}"
    );
    for expected in [
        "\"dry_run\":false",
        "\"op_id\":\"",
        &format!("\"target_op_id\":\"{}\"", save_a.op_id.render()),
        "\"target_op_type\":\"save\"",
        "\"working_copy_summary\":{\"total\":1,\"revert\":0,\"remove\":1,\"restore\":0}",
        "\"checkout\":{\"written\":0,\"removed\":1,",
        "\"name\":\"feat\",\"status\":\"deleted\"",
    ] {
        assert!(
            apply_out.contains(expected),
            "missing {expected} in apply JSON: {apply_out}"
        );
    }
    assert!(!apply_out.contains("\"op_id\":null"), "{apply_out}");
    assert!(apply_out.ends_with("}}\n"), "{apply_out}");
    assert!(!ord.work().join("b.txt").exists());
    assert_eq!(fs::read(ord.work().join("a.txt")).unwrap(), b"alpha\n");
}

#[test]
fn undo_selective_reverts_earlier_save_while_keeping_newer_work_and_verifies() {
    let ord = OrdHarness::shared("undo-selective-e2e");
    ok(ord.run_in_process(["init", "--no-git"]), "init");

    fs::write(ord.work().join("a.txt"), b"from a\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "add a"]), "save a");
    let save_a = inspect_ops(&ord)
        .into_iter()
        .rev()
        .find(|op| op.op_type == op_type::SAVE)
        .unwrap();
    let save_a_id = short_op_id(&save_a);

    fs::write(ord.work().join("b.txt"), b"from b\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "add b"]), "save b");
    let oplog_before = fs::read(ord.work().join(".ord/oplog")).unwrap();

    // --dry-run previews removing a.txt without mutating anything.
    let preview = ok(
        ord.run_in_process(["undo", "--op", &save_a_id, "--selective", "--dry-run"]),
        "undo --selective --dry-run",
    );
    assert!(preview.contains("remove a.txt"), "{preview}");
    assert!(!preview.contains("b.txt"), "{preview}");
    assert!(ord.work().join("a.txt").exists());
    assert!(ord.work().join("b.txt").exists());
    assert_eq!(
        fs::read(ord.work().join(".ord/oplog")).unwrap(),
        oplog_before
    );

    // Non-interactive shell without --yes must refuse.
    let refused = ord.run_in_process(["undo", "--op", &save_a_id, "--selective"]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(
        stderr(&refused).contains("--yes"),
        "expected --yes guidance, got: {}",
        stderr(&refused)
    );
    assert!(ord.work().join("a.txt").exists());

    // Applying with --yes removes a.txt while preserving b.txt.
    let applied = ok(
        ord.run_in_process(["undo", "--op", &save_a_id, "--selective", "--yes"]),
        "undo --selective --yes",
    );
    assert!(applied.contains("remove a.txt"), "{applied}");
    assert!(applied.contains("selectively undid operation"), "{applied}");
    assert!(!ord.work().join("a.txt").exists());
    assert_eq!(fs::read(ord.work().join("b.txt")).unwrap(), b"from b\n");

    ok(
        ord.run_in_process(["verify"]),
        "verify after selective undo",
    );
    let ops = inspect_ops(&ord);
    let latest = ops.last().unwrap();
    assert_eq!(latest.op_type, op_type::UNDO_SELECTIVE);
    assert_eq!(latest.second_input.as_ref(), Some(&save_a.op_id));
}

#[test]
fn undo_selective_records_conflict_on_overlapping_edits() {
    let ord = OrdHarness::shared("undo-selective-conflict");
    ok(ord.run_in_process(["init", "--no-git"]), "init");

    fs::write(ord.work().join("shared.txt"), b"base\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "base"]), "save base");

    fs::write(ord.work().join("shared.txt"), b"first edit\n").unwrap();
    ok(
        ord.run_in_process(["save", "-m", "first edit"]),
        "save first",
    );
    let first_save = inspect_ops(&ord)
        .into_iter()
        .rev()
        .find(|op| op.op_type == op_type::SAVE)
        .unwrap();
    let first_id = short_op_id(&first_save);

    fs::write(ord.work().join("shared.txt"), b"second edit\n").unwrap();
    ok(
        ord.run_in_process(["save", "-m", "second edit"]),
        "save second",
    );

    let out = ok(
        ord.run_in_process(["undo", "--op", &first_id, "--selective", "--yes"]),
        "selective undo with conflict",
    );
    assert!(out.contains("conflict shared.txt"), "{out}");

    let conflicts = ok(ord.run_in_process(["resolve", "--list"]), "resolve --list");
    assert!(conflicts.contains("shared.txt"), "{conflicts}");
    ok(
        ord.run_in_process(["verify"]),
        "verify with recorded conflict",
    );
}

#[test]
fn verify_emits_recovery_hint_and_repair_salvages_mid_file_oplog_corruption() {
    let ord = OrdHarness::shared("verify-repair-salvage");
    ok(ord.run_in_process(["init", "--no-git"]), "init");

    fs::write(ord.work().join("a.txt"), b"keep a\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "add a"]), "save a");
    let ops_at_a = inspect_ops(&ord);
    let valid_prefix_count = ops_at_a.len();
    let last_valid_op_id = ops_at_a.last().unwrap().op_id.render();
    let oplog_path = ord.work().join(".ord/oplog");
    let prefix_len = fs::metadata(&oplog_path).unwrap().len();

    fs::write(ord.work().join("b.txt"), b"discard b\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "add b"]), "save b");
    fs::write(ord.work().join("c.txt"), b"discard c\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "add c"]), "save c");

    // Corrupt a byte inside the first frame after `save a` (mid-file corruption:
    // valid frames for `save b` and `save c` still follow).
    let mut damaged = fs::read(&oplog_path).unwrap();
    let corrupt_offset = usize::try_from(prefix_len).unwrap() + 12;
    damaged[corrupt_offset] ^= 0xFF;
    fs::write(&oplog_path, &damaged).unwrap();

    // 1. Plain `ord verify` fails and emits an actionable recovery hint.
    let verify_fail = ord.run_in_process(["verify"]);
    assert_eq!(verify_fail.status.code(), Some(1));
    let verify_err = stderr(&verify_fail);
    assert!(
        verify_err.contains(&format!(
            "verification failed at operation {valid_prefix_count}:"
        )),
        "{verify_err}"
    );
    assert!(verify_err.contains("keep .ord intact"), "{verify_err}");
    assert!(
        verify_err.contains("ord verify --repair --dry-run"),
        "{verify_err}"
    );
    assert!(verify_err.contains("ord bugreport"), "{verify_err}");

    // 2. `ord verify --repair --dry-run` reports salvageable prefix without modifying `.ord`.
    let dry = ok(
        ord.run_in_process(["verify", "--repair", "--dry-run"]),
        "verify --repair --dry-run",
    );
    assert!(
        dry.contains(&format!(
            "oplog corruption detected at operation {valid_prefix_count}"
        )),
        "{dry}"
    );
    assert!(
        dry.contains(&format!(
            "salvageable prefix: {valid_prefix_count} valid operations"
        )),
        "{dry}"
    );
    assert!(dry.contains(&last_valid_op_id), "{dry}");
    assert_eq!(fs::read(&oplog_path).unwrap(), damaged);

    // 3. `ord verify --repair` without `--yes` refuses in non-interactive shells.
    let needs_yes = ord.run_in_process(["verify", "--repair"]);
    assert_eq!(needs_yes.status.code(), Some(1));
    assert!(
        stderr(&needs_yes).contains("--yes"),
        "{}",
        stderr(&needs_yes)
    );
    assert_eq!(fs::read(&oplog_path).unwrap(), damaged);

    // 4. `ord verify --repair --yes` backs up `.ord`, truncates oplog, re-syncs working copy, and passes verify.
    let repaired = ok(
        ord.run_in_process(["verify", "--repair", "--yes"]),
        "verify --repair --yes",
    );
    assert!(repaired.contains("backed up .ord to"), "{repaired}");
    assert!(repaired.contains(&last_valid_op_id), "{repaired}");
    assert!(repaired.contains("verified"), "{repaired}");

    // Verify untouched backup exists inside `.ord/backups/` and holds the original damaged oplog.
    let root_backups: Vec<_> = fs::read_dir(ord.work())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|name| name.starts_with(".ord-backup-"))
        })
        .collect();
    assert!(
        root_backups.is_empty(),
        "must not create .ord-backup-* in working copy root"
    );
    let backups: Vec<_> = fs::read_dir(ord.work().join(".ord/backups"))
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|name| name.starts_with("repair-"))
        })
        .collect();
    assert_eq!(
        backups.len(),
        1,
        "expected exactly one .ord/backups/repair-* dir"
    );
    let backup_oplog = fs::read(backups[0].path().join("oplog")).unwrap();
    assert_eq!(backup_oplog, damaged);

    // Working copy is re-synced to the last valid view (`a.txt` kept, `b.txt`/`c.txt` removed).
    assert_eq!(fs::read(ord.work().join("a.txt")).unwrap(), b"keep a\n");
    assert!(!ord.work().join("b.txt").exists());
    assert!(!ord.work().join("c.txt").exists());

    // Subsequent `ord verify` passes cleanly.
    let verified = ok(ord.run_in_process(["verify"]), "verify after repair");
    assert!(
        verified.contains(&format!("verified {valid_prefix_count} operations")),
        "{verified}"
    );
}

#[test]
fn verify_repair_refuses_when_reachable_object_is_missing() {
    let ord = OrdHarness::shared("verify-repair-missing-obj");
    ok(ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("a.txt"), b"data\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "add a"]), "save a");

    let obj = find_first_object_file(&ord.work().join(".ord/objects")).unwrap();
    fs::remove_file(&obj).unwrap();
    let oplog_before = fs::read(ord.work().join(".ord/oplog")).unwrap();

    let out = ord.run_in_process(["verify", "--repair", "--yes"]);
    assert_eq!(out.status.code(), Some(1));
    let err = stderr(&out);
    assert!(err.contains("cannot safely repair"), "{err}");
    assert!(err.contains("missing object"), "{err}");
    assert_eq!(
        fs::read(ord.work().join(".ord/oplog")).unwrap(),
        oplog_before
    );
    let root_backups: Vec<_> = fs::read_dir(ord.work())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|name| name.starts_with(".ord-backup-"))
        })
        .collect();
    assert!(
        root_backups.is_empty(),
        "must not create backup in working copy root when refusing repair"
    );
    assert!(
        !ord.work().join(".ord/backups").exists(),
        "must not create .ord/backups when refusing repair"
    );
}

#[test]
fn bugreport_generates_sanitized_markdown_json_and_file_without_leaking_secrets() {
    let ord = OrdHarness::shared("bugreport-e2e");
    ok(ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(
        ord.work().join("secret.txt"),
        b"TOP_SECRET_WORKING_COPY_CONTENT\n",
    )
    .unwrap();
    ok(
        ord.run_in_process(["save", "-m", "add secret"]),
        "save secret",
    );

    let repo_abs = ord.work().to_string_lossy().to_string();

    // Markdown stdout
    let md = ok(ord.run_in_process(["bugreport"]), "bugreport markdown");
    assert!(md.contains("# Ordinality Bug Report"), "{md}");
    assert!(
        md.contains("## Repository Configuration (Redacted)"),
        "{md}"
    );
    assert!(md.contains("- Status: passed"), "{md}");
    assert!(md.contains("## Recent Operations"), "{md}");
    assert!(!md.contains("TOP_SECRET_WORKING_COPY_CONTENT"), "{md}");
    assert!(!md.contains(&repo_abs), "leaked repo path in:\n{md}");
    assert!(!md.contains("Secret_Key_Text"), "{md}");
    assert!(!md.contains("pqvcs/secretkey/"), "{md}");
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
        && home != "/"
    {
        assert!(!md.contains(&home), "leaked HOME path in:\n{md}");
    }

    // JSON stdout
    let js = ok(
        ord.run_in_process(["bugreport", "--json"]),
        "bugreport json",
    );
    assert!(js.contains("\"command\":\"bugreport\""), "{js}");
    assert!(js.contains("\"repository_found\":true"), "{js}");
    assert!(js.contains("\"status\":\"passed\""), "{js}");
    assert!(!js.contains("TOP_SECRET_WORKING_COPY_CONTENT"), "{js}");
    assert!(!js.contains(&repo_abs), "leaked repo path in json:\n{js}");

    // --output <PATH>
    let out_dir = TestDir::new("bugreport-out");
    let out_file = out_dir.path().join("report.md");
    ok(
        ord.run_in_process(["bugreport", "--output", out_file.to_str().unwrap()]),
        "bugreport --output",
    );
    let written = fs::read_to_string(&out_file).unwrap();
    assert!(written.contains("# Ordinality Bug Report"), "{written}");
    assert!(!written.contains(&repo_abs), "{written}");

    // Outside any repository
    let outside = TestDir::new("bugreport-outside");
    let out_outside = ord.run_in_process_in(outside.path(), ["bugreport"]);
    let outside_md = ok(out_outside, "bugreport outside repo");
    assert!(
        outside_md.contains("not inside an `ord` repository"),
        "{outside_md}"
    );
    assert!(outside_md.contains("- Commit: "), "{outside_md}");
    assert!(
        outside_md.contains("## Doctor Checks (Redacted)"),
        "{outside_md}"
    );
}

#[test]
fn bugreport_completes_nonblocking_under_active_writer_lock_with_redacted_doctor_and_metadata() {
    let ord = OrdHarness::shared("bugreport-lock-safe");
    ok(ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(
        ord.work().join("secret.txt"),
        b"TOP_SECRET_UNDER_LOCK_CONTENT\n",
    )
    .unwrap();
    ok(
        ord.run_in_process(["save", "-m", "save before lock"]),
        "save",
    );

    // Hold an exclusive write lock on `.ord/lock` so any blocking LockMode::Read
    // open would hang or time out.
    let _write_lock = Repo::open(&ord.work(), LockMode::Write).unwrap();

    let repo_abs = ord.work().to_string_lossy().to_string();
    let key_dir_abs = ord.key_dir().to_string_lossy().to_string();

    // Markdown output completes immediately and includes all diagnostic sections.
    let md = ok(
        ord.run_in_process(["bugreport"]),
        "bugreport markdown under lock",
    );
    assert!(md.contains("# Ordinality Bug Report"), "{md}");
    assert!(md.contains("- Commit: "), "{md}");
    assert!(md.contains("- Git: "), "{md}");
    assert!(md.contains("## Doctor Checks (Redacted)"), "{md}");
    assert!(
        md.contains("## Repository Configuration (Redacted)"),
        "{md}"
    );
    assert!(md.contains("- lock_status: writer_active"), "{md}");
    assert!(md.contains("## Orphan Scan (Redacted)"), "{md}");
    assert!(md.contains(".ord/lock"), "{md}");
    assert!(md.contains("## Recent Operations"), "{md}");
    assert!(!md.contains("TOP_SECRET_UNDER_LOCK_CONTENT"), "{md}");
    assert!(!md.contains(&repo_abs), "leaked repo path in:\n{md}");
    assert!(!md.contains(&key_dir_abs), "leaked key dir in:\n{md}");

    // JSON output completes immediately and includes commit, git_version, doctor_checks, lock_status, and orphans.
    let js = ok(
        ord.run_in_process(["bugreport", "--json"]),
        "bugreport json under lock",
    );
    assert!(js.contains("\"command\":\"bugreport\""), "{js}");
    assert!(js.contains("\"commit\":\""), "{js}");
    assert!(js.contains("\"git_version\":"), "{js}");
    assert!(js.contains("\"doctor_checks\":["), "{js}");
    assert!(js.contains("\"repository_found\":true"), "{js}");
    assert!(js.contains("\"lock_status\":\"writer_active\""), "{js}");
    assert!(js.contains("\"orphans\":{"), "{js}");
    assert!(js.contains("\"recent_operations\":["), "{js}");
    assert!(!js.contains("TOP_SECRET_UNDER_LOCK_CONTENT"), "{js}");
    assert!(!js.contains(&repo_abs), "leaked repo path in json:\n{js}");
    assert!(!js.contains(&key_dir_abs), "leaked key dir in json:\n{js}");
}

#[test]
fn bugreport_reports_and_redacts_ord_key_dir_and_explicit_key_store_override() {
    let ord = OrdHarness::new("bugreport-ord-key-dir");
    ok(ord.run_in_process(["init", "--no-git"]), "init");
    let key_dir = ord.key_dir();
    let key_dir_abs = key_dir.to_string_lossy().to_string();
    let key_dir_escaped = key_dir_abs.replace('\\', "\\\\");

    // 1. In-process with ORD_KEY_DIR set and PQVCS_KEY_DIR unset.
    let ord_key_dir_env = [
        ("PQVCS_KEY_DIR", None),
        ("ORD_KEY_DIR", Some(key_dir.as_os_str())),
    ];
    let md = ok(
        ord.run_in_process_with_env(&ord.work(), ["bugreport"], &ord_key_dir_env),
        "bugreport markdown with ORD_KEY_DIR",
    );
    assert!(md.contains("- `ORD_KEY_DIR` set: yes"), "{md}");
    assert!(!md.contains(&key_dir_abs), "leaked ORD_KEY_DIR in:\n{md}");
    assert!(
        !md.contains(&key_dir_escaped),
        "leaked escaped ORD_KEY_DIR in:\n{md}"
    );
    assert!(md.contains("<KEY_DIR>"), "{md}");

    let js = ok(
        ord.run_in_process_with_env(&ord.work(), ["bugreport", "--json"], &ord_key_dir_env),
        "bugreport json with ORD_KEY_DIR",
    );
    assert!(js.contains("\"ord_key_dir_set\":true"), "{js}");
    assert!(js.contains("\"pqvcs_key_dir_set\":false"), "{js}");
    assert!(
        !js.contains(&key_dir_abs),
        "leaked ORD_KEY_DIR in json:\n{js}"
    );
    assert!(
        !js.contains(&key_dir_escaped),
        "leaked escaped ORD_KEY_DIR in json:\n{js}"
    );
    assert!(js.contains("<KEY_DIR>"), "{js}");

    // 2. In-process with explicit RunContext::with_key_store_dir and env vars unset.
    let mut env = pqvcs_cli::test_env::EnvGuard::new();
    env.remove("ORD_KEY_DIR");
    env.remove("PQVCS_KEY_DIR");

    let md_out = pqvcs_cli_runtime::OutputBuffer::new();
    let md_err = pqvcs_cli_runtime::OutputBuffer::new();
    let md_ctx = ord
        .run_context()
        .with_output_buffers(md_out.clone(), md_err);
    pqvcs_cli::commands::bugreport::bugreport(
        &pqvcs_cli::commands::bugreport::BugreportArgs { output: None },
        &md_ctx,
    )
    .unwrap();
    let override_md = String::from_utf8(md_out.take_bytes()).unwrap();
    assert!(
        override_md.contains("- `ORD_KEY_DIR` set: no"),
        "{override_md}"
    );
    assert!(
        !override_md.contains(&key_dir_abs),
        "leaked key_store_dir override in:\n{override_md}"
    );
    assert!(
        !override_md.contains(&key_dir_escaped),
        "leaked escaped key_store_dir override in:\n{override_md}"
    );
    assert!(override_md.contains("<KEY_DIR>"), "{override_md}");

    let js_out = pqvcs_cli_runtime::OutputBuffer::new();
    let js_err = pqvcs_cli_runtime::OutputBuffer::new();
    let js_ctx = ord
        .run_context()
        .with_json(true)
        .with_output_buffers(js_out.clone(), js_err);
    pqvcs_cli::commands::bugreport::bugreport(
        &pqvcs_cli::commands::bugreport::BugreportArgs { output: None },
        &js_ctx,
    )
    .unwrap();
    let override_js = String::from_utf8(js_out.take_bytes()).unwrap();
    assert!(
        override_js.contains("\"ord_key_dir_set\":false"),
        "{override_js}"
    );
    assert!(
        override_js.contains("\"pqvcs_key_dir_set\":false"),
        "{override_js}"
    );
    assert!(
        !override_js.contains(&key_dir_abs),
        "leaked key_store_dir override in json:\n{override_js}"
    );
    assert!(
        !override_js.contains(&key_dir_escaped),
        "leaked escaped key_store_dir override in json:\n{override_js}"
    );
    assert!(override_js.contains("<KEY_DIR>"), "{override_js}");
}
