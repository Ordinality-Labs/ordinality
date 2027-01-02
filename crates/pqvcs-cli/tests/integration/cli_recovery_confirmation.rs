//! End-to-end CLI integration tests for unified recovery previews and tiered
//! confirmation guards across `ord undo`, `ord undo --op`, `ord op restore`,
//! and `ord agent rollback`.

use std::fs;
use std::io::Cursor;

use pqvcs_cli::commands::undo::{undo_with_terminal_and_input_for_test, UndoArgs};
use pqvcs_cli::commands::RunContext;
use pqvcs_cli::error::CliError;
use pqvcs_cli::ops::{IndexedOp, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli_agent::commands::agent::{
    agent_rollback_with_terminal_and_input_for_test, AgentRollbackArgs,
};
use pqvcs_cli_core::env::EnvGuard;
use pqvcs_cli_inspect::commands::op::{op_restore_with_terminal_and_input_for_test, OpRestoreArgs};
use pqvcs_cli_runtime::OutputBuffer;
use pqvcs_cli_test_support::OrdHarness;
use pqvcs_kernel::record::op_type;

use crate::in_process_runner::OrdHarnessInProcessExt;

fn ok(out: std::process::Output, label: &str) -> String {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{label} failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8(out.stdout).expect("utf-8 stdout")
}

fn inspect_ops(ord: &OrdHarness) -> Vec<IndexedOp> {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    idx.ops().to_vec()
}

fn short_op_id(op: &IndexedOp) -> String {
    hex::encode(op.op_id.digest()).chars().take(12).collect()
}

fn captured_ctx(ord: &OrdHarness) -> (EnvGuard, RunContext, OutputBuffer, OutputBuffer) {
    let mut env = EnvGuard::new();
    env.set("ORD_KEY_DIR", ord.key_dir());
    env.set("ORD_ALLOW_UNENCRYPTED_KEY", "1");
    env.remove("ORD_NON_INTERACTIVE");
    env.remove("ORD_AGENT_RUN");
    env.remove("ORD_AGENT_KEY");
    let stdout = OutputBuffer::new();
    let stderr = OutputBuffer::new();
    let ctx = RunContext::resolve_from(&ord.work(), &[], None)
        .unwrap()
        .with_output_buffers(stdout.clone(), stderr.clone());
    (env, ctx, stdout, stderr)
}

#[test]
fn bare_undo_remains_non_prompting_and_accepts_yes() {
    let ord = OrdHarness::shared("recovery-bare-undo-yes");
    ok(ord.run_in_process(["init", "--no-git"]), "init");

    fs::write(ord.work().join("a.txt"), b"v1\n").unwrap();
    ok(ord.run_in_process(["status"]), "snapshot v1");
    fs::write(ord.work().join("a.txt"), b"v2\n").unwrap();
    ok(ord.run_in_process(["status"]), "snapshot v2");
    fs::write(ord.work().join("a.txt"), b"v3\n").unwrap();
    ok(ord.run_in_process(["status"]), "snapshot v3");

    // Bare `ord undo` still executes immediately without prompting.
    ok(ord.run_in_process(["undo"]), "bare undo");
    assert_eq!(fs::read(ord.work().join("a.txt")).unwrap(), b"v2\n");

    // `ord undo --yes` succeeds without a clap argument error and reverts the next operation.
    ok(ord.run_in_process(["undo", "--yes"]), "undo --yes");
    assert_eq!(fs::read(ord.work().join("a.txt")).unwrap(), b"v1\n");

    // `ord undo -y --json` also succeeds.
    let json_out = ok(
        ord.run_in_process(["undo", "-y", "--json"]),
        "undo -y --json",
    );
    assert!(
        json_out.contains("\"command\":\"undo\",\"ok\":true"),
        "{json_out}"
    );
    assert!(!ord.work().join("a.txt").exists());
}

#[test]
fn undo_op_enforces_needs_yes_and_supports_interactive_accept_decline_stat_diff() {
    let ord = OrdHarness::shared("recovery-undo-op-confirm");
    ok(ord.run_in_process(["init", "--no-git"]), "init");

    fs::write(ord.work().join("a.txt"), b"v1\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "v1"]), "save v1");
    fs::write(ord.work().join("a.txt"), b"v2\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "v2"]), "save v2");
    let save_v2 = inspect_ops(&ord)
        .into_iter()
        .rev()
        .find(|op| op.op_type == op_type::SAVE)
        .unwrap();
    let save_v2_id = short_op_id(&save_v2);

    fs::write(ord.work().join("a.txt"), b"v3\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "v3"]), "save v3");

    // Non-interactive `--json` without `--yes` fails with `confirmation_required`.
    let json_refused = ord.run_in_process(["undo", "--op", &save_v2_id, "--json"]);
    assert_eq!(json_refused.status.code(), Some(1));
    let json_err = String::from_utf8(json_refused.stderr).unwrap();
    assert!(
        json_err.contains("\"kind\":\"confirmation_required\""),
        "{json_err}"
    );

    // Non-interactive human mode without `--yes` fails with confirmation hint.
    let human_refused = ord.run_in_process(["undo", "--op", &save_v2_id]);
    assert_eq!(human_refused.status.code(), Some(1));
    let human_err = String::from_utf8(human_refused.stderr).unwrap();
    assert!(human_err.contains("pass --yes"), "{human_err}");

    // Dirty working copy: interactive `s`, `d`, then `n` records the recovery snapshot
    // and exits cleanly without applying the undo.
    fs::write(ord.work().join("a.txt"), b"dirty-edit\n").unwrap();
    {
        let (_env, ctx, stdout, _stderr) = captured_ctx(&ord);
        let args = UndoArgs {
            op: Some(save_v2_id.clone()),
            ..UndoArgs::default()
        };
        let mut input = Cursor::new(b"s\nd\nn\n".to_vec());
        undo_with_terminal_and_input_for_test(&args, &ctx, true, &mut input).unwrap();
        let rendered = String::from_utf8(stdout.take_bytes()).unwrap();
        assert!(rendered.contains("would undo"), "{rendered}");
        assert!(rendered.contains("revert a.txt"), "{rendered}");
        assert!(
            rendered.contains("Undo these changes? [y/N/d/s]"),
            "{rendered}"
        );
        assert!(rendered.contains("1 file changed"), "{rendered}");
        assert!(rendered.contains("-dirty-edit"), "{rendered}");
        assert!(rendered.contains("+v2"), "{rendered}");
        assert!(
            rendered.contains("not undoing; no changes applied"),
            "{rendered}"
        );
    }
    assert_eq!(fs::read(ord.work().join("a.txt")).unwrap(), b"dirty-edit\n");
    assert!(
        !inspect_ops(&ord)
            .iter()
            .any(|op| op.op_type == op_type::UNDO),
        "declining undo --op must not append UNDO"
    );

    // Interactive accept (`y`) applies the undo.
    {
        let (_env, ctx, stdout, _stderr) = captured_ctx(&ord);
        let args = UndoArgs {
            op: Some(save_v2_id.clone()),
            ..UndoArgs::default()
        };
        let mut input = Cursor::new(b"y\n".to_vec());
        undo_with_terminal_and_input_for_test(&args, &ctx, true, &mut input).unwrap();
        let rendered = String::from_utf8(stdout.take_bytes()).unwrap();
        assert!(rendered.contains("undid "), "{rendered}");
    }
    assert_eq!(fs::read(ord.work().join("a.txt")).unwrap(), b"v2\n");
    assert_eq!(inspect_ops(&ord).last().unwrap().op_type, op_type::UNDO);

    // Non-interactive `--yes --json` succeeds with the backward-compatible schema.
    let latest_undo_id = short_op_id(inspect_ops(&ord).last().unwrap());
    let json_ok = ok(
        ord.run_in_process(["undo", "--op", &latest_undo_id, "--yes", "--json"]),
        "undo --op --yes --json",
    );
    assert!(
        json_ok.contains("\"schema\":\"pqvcs/undo/v1\""),
        "{json_ok}"
    );
    assert!(json_ok.contains("\"mode\":\"op\""), "{json_ok}");
    assert_eq!(fs::read(ord.work().join("a.txt")).unwrap(), b"dirty-edit\n");
}

#[test]
fn op_restore_enforces_needs_yes_and_supports_interactive_accept_decline_stat_diff() {
    let ord = OrdHarness::shared("recovery-op-restore-confirm");
    ok(ord.run_in_process(["init", "--no-git"]), "init");

    fs::write(ord.work().join("a.txt"), b"alpha\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "add a"]), "save a");
    let save_a = inspect_ops(&ord)
        .into_iter()
        .rev()
        .find(|op| op.op_type == op_type::SAVE)
        .unwrap();
    let save_a_id = short_op_id(&save_a);

    fs::write(ord.work().join("a.txt"), b"beta\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "edit a"]), "save b");
    ok(
        ord.run_in_process(["branch", "create", "feat"]),
        "branch create feat",
    );

    // `--json` without `--yes` fails with `confirmation_required`.
    let json_refused = ord.run_in_process(["--json", "op", "restore", &save_a_id]);
    assert_eq!(json_refused.status.code(), Some(1));
    let json_err = String::from_utf8(json_refused.stderr).unwrap();
    assert!(
        json_err.contains("\"kind\":\"confirmation_required\""),
        "{json_err}"
    );

    // Non-interactive human mode without `--yes` returns `NeedsYes`.
    {
        let (_env, ctx, _stdout, _stderr) = captured_ctx(&ord);
        let args = OpRestoreArgs {
            op: Some(save_a_id.clone()),
            ..OpRestoreArgs::default()
        };
        let mut input = Cursor::new(b"y\n".to_vec());
        let err = op_restore_with_terminal_and_input_for_test(&args, &ctx, false, &mut input)
            .unwrap_err();
        assert!(matches!(err, CliError::NeedsYes), "{err:?}");
    }

    // Dirty working copy: interactive `s`, `d`, then `n` declines cleanly after recovery snapshot.
    fs::write(ord.work().join("a.txt"), b"dirty-op-restore\n").unwrap();
    {
        let (_env, ctx, stdout, _stderr) = captured_ctx(&ord);
        let args = OpRestoreArgs {
            op: Some(save_a_id.clone()),
            ..OpRestoreArgs::default()
        };
        let mut input = Cursor::new(b"s\nd\nn\n".to_vec());
        op_restore_with_terminal_and_input_for_test(&args, &ctx, true, &mut input).unwrap();
        let rendered = String::from_utf8(stdout.take_bytes()).unwrap();
        assert!(rendered.contains("would restore operation"), "{rendered}");
        assert!(rendered.contains("revert a.txt"), "{rendered}");
        assert!(rendered.contains("deleted feat"), "{rendered}");
        assert!(
            rendered.contains("Restore this operation? [y/N/d/s]"),
            "{rendered}"
        );
        assert!(rendered.contains("1 file changed"), "{rendered}");
        assert!(rendered.contains("-dirty-op-restore"), "{rendered}");
        assert!(rendered.contains("+alpha"), "{rendered}");
        assert!(
            rendered.contains("not restoring; no changes applied"),
            "{rendered}"
        );
    }
    assert_eq!(
        fs::read(ord.work().join("a.txt")).unwrap(),
        b"dirty-op-restore\n"
    );
    assert!(
        !inspect_ops(&ord)
            .iter()
            .any(|op| op.op_type == op_type::OP_RESTORE),
        "declining op restore must not append OP_RESTORE"
    );

    // Interactive accept (`y`) applies the restore.
    {
        let (_env, ctx, stdout, _stderr) = captured_ctx(&ord);
        let args = OpRestoreArgs {
            op: Some(save_a_id.clone()),
            ..OpRestoreArgs::default()
        };
        let mut input = Cursor::new(b"y\n".to_vec());
        op_restore_with_terminal_and_input_for_test(&args, &ctx, true, &mut input).unwrap();
        let rendered = String::from_utf8(stdout.take_bytes()).unwrap();
        assert!(rendered.contains("restored operation "), "{rendered}");
    }
    assert_eq!(fs::read(ord.work().join("a.txt")).unwrap(), b"alpha\n");
    assert_eq!(
        inspect_ops(&ord).last().unwrap().op_type,
        op_type::OP_RESTORE
    );
}

#[test]
fn agent_rollback_enforces_needs_yes_renders_stat_patch_and_supports_interactive_confirm() {
    let ord = OrdHarness::shared("recovery-agent-rollback-confirm");
    ok(ord.run_in_process(["init", "--no-git"]), "init");

    fs::write(ord.work().join("app.txt"), b"v0\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "v0"]), "save v0");

    // Run a real agent session that creates a checkpoint `step-1` and then edits `app.txt`.
    let agent_cmd = if cfg!(windows) {
        vec![
            "agent",
            "--name",
            "rb-bot",
            "--",
            "cmd",
            "/C",
            "echo v1>app.txt",
        ]
    } else {
        vec![
            "agent",
            "--name",
            "rb-bot",
            "--",
            "sh",
            "-c",
            "printf 'v1\\n' > app.txt",
        ]
    };
    ok(ord.run_in_process(agent_cmd), "agent run");

    let run_op = inspect_ops(&ord)
        .into_iter()
        .rev()
        .find(|op| op.op_type == op_type::RUN_START)
        .expect("RUN_START recorded");
    let run_hex = hex::encode(run_op.run.as_deref().unwrap());
    let run_prefix = &run_hex[..8];

    // 1. `--dry-run --stat --patch` renders diffstat and unified patches without mutating oplog.
    let ops_before_dry = inspect_ops(&ord).len();
    let dry_out = ok(
        ord.run_in_process([
            "agent",
            "rollback",
            "--to-start",
            "--run",
            run_prefix,
            "--dry-run",
            "--stat",
            "--patch",
        ]),
        "agent rollback --dry-run --stat --patch",
    );
    assert!(
        dry_out.contains("would roll back to run start"),
        "{dry_out}"
    );
    assert!(dry_out.contains("revert app.txt"), "{dry_out}");
    assert!(
        dry_out.contains("1 file changed, 1 insertion(+), 1 deletion(-)"),
        "{dry_out}"
    );
    assert!(dry_out.contains("-v1"), "{dry_out}");
    assert!(dry_out.contains("+v0"), "{dry_out}");
    assert_eq!(inspect_ops(&ord).len(), ops_before_dry);

    // 2. `--json` without `--yes` fails with `confirmation_required`.
    let json_refused = ord.run_in_process([
        "agent",
        "rollback",
        "--to-start",
        "--run",
        run_prefix,
        "--json",
    ]);
    assert_eq!(json_refused.status.code(), Some(1));
    let json_err = String::from_utf8(json_refused.stderr).unwrap();
    assert!(
        json_err.contains("\"kind\":\"confirmation_required\""),
        "{json_err}"
    );

    // 3. Non-interactive human mode without `--yes` fails with `NeedsYes`.
    let human_refused =
        ord.run_in_process(["agent", "rollback", "--to-start", "--run", run_prefix]);
    assert_eq!(human_refused.status.code(), Some(1));
    let human_err = String::from_utf8(human_refused.stderr).unwrap();
    assert!(human_err.contains("pass --yes"), "{human_err}");

    // 4. Dirty working copy: interactive `s`, `d`, then `n` declines cleanly after recovery snapshot.
    fs::write(ord.work().join("app.txt"), b"dirty-rb\n").unwrap();
    {
        let (_env, ctx, stdout, _stderr) = captured_ctx(&ord);
        let args = AgentRollbackArgs {
            to_start: true,
            run: Some(run_prefix.to_owned()),
            ..AgentRollbackArgs::default()
        };
        let mut input = Cursor::new(b"s\nd\nn\n".to_vec());
        agent_rollback_with_terminal_and_input_for_test(&args, &ctx, true, &mut input).unwrap();
        let rendered = String::from_utf8(stdout.take_bytes()).unwrap();
        assert!(
            rendered.contains("would roll back to run start"),
            "{rendered}"
        );
        assert!(rendered.contains("revert app.txt"), "{rendered}");
        assert!(
            rendered.contains("Roll back these changes? [y/N/d/s]"),
            "{rendered}"
        );
        assert!(rendered.contains("1 file changed"), "{rendered}");
        assert!(rendered.contains("-dirty-rb"), "{rendered}");
        assert!(rendered.contains("+v0"), "{rendered}");
        assert!(
            rendered.contains("not rolling back; no changes applied"),
            "{rendered}"
        );
    }
    assert_eq!(fs::read(ord.work().join("app.txt")).unwrap(), b"dirty-rb\n");
    assert!(
        !inspect_ops(&ord)
            .iter()
            .any(|op| op.op_type == op_type::OP_RESTORE),
        "declining agent rollback must not append OP_RESTORE"
    );

    // 5. Interactive accept (`y`) applies the rollback.
    {
        let (_env, ctx, stdout, _stderr) = captured_ctx(&ord);
        let args = AgentRollbackArgs {
            to_start: true,
            run: Some(run_prefix.to_owned()),
            ..AgentRollbackArgs::default()
        };
        let mut input = Cursor::new(b"y\n".to_vec());
        agent_rollback_with_terminal_and_input_for_test(&args, &ctx, true, &mut input).unwrap();
        let rendered = String::from_utf8(stdout.take_bytes()).unwrap();
        assert!(rendered.contains("rolled back to run start"), "{rendered}");
    }
    assert_eq!(fs::read(ord.work().join("app.txt")).unwrap(), b"v0\n");

    // 6. `--yes --stat --patch` applies and renders diffstat and patch in post-apply human output.
    fs::write(ord.work().join("app.txt"), b"v2-after\n").unwrap();
    let apply_stat_patch = ok(
        ord.run_in_process([
            "agent",
            "rollback",
            "--to-start",
            "--run",
            run_prefix,
            "--yes",
            "--stat",
            "-p",
        ]),
        "agent rollback --yes --stat -p",
    );
    assert!(
        apply_stat_patch.contains("rolled back to run start"),
        "{apply_stat_patch}"
    );
    assert!(
        apply_stat_patch.contains("1 file changed, 1 insertion(+), 1 deletion(-)"),
        "{apply_stat_patch}"
    );
    assert!(apply_stat_patch.contains("-v2-after"), "{apply_stat_patch}");
    assert!(apply_stat_patch.contains("+v0"), "{apply_stat_patch}");
    assert_eq!(fs::read(ord.work().join("app.txt")).unwrap(), b"v0\n");

    // 7. `--yes --json` preserves the backward-compatible JSON schema.
    let json_ok = ok(
        ord.run_in_process([
            "agent",
            "rollback",
            "--to-start",
            "--run",
            run_prefix,
            "--yes",
            "--json",
        ]),
        "agent rollback --yes --json",
    );
    assert!(
        json_ok.contains("\"command\":\"agent rollback\",\"ok\":true"),
        "{json_ok}"
    );
    assert!(json_ok.contains("\"dry_run\":false"), "{json_ok}");
    assert!(json_ok.contains("\"to_start\":true"), "{json_ok}");
}
