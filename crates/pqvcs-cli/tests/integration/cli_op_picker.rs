//! Deterministic non-PTY integration tests for the shared lock-free interactive
//! operation picker across `ord undo -i` and `ord op restore -i`.

use std::fs;
use std::io::{self, BufRead, Cursor, Read};
use std::path::PathBuf;

use pqvcs_cli::commands::undo::{undo_with_terminal_and_input_for_test, UndoArgs};
use pqvcs_cli::commands::RunContext;
use pqvcs_cli::error::CliError;
use pqvcs_cli::ops::{record, IndexedOp, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli_core::env::EnvGuard;
use pqvcs_cli_inspect::commands::op::{op_restore_with_terminal_and_input_for_test, OpRestoreArgs};
use pqvcs_cli_runtime::OutputBuffer;
use pqvcs_cli_test_support::fixture::ord_store_snapshot;
use pqvcs_cli_test_support::{current_view, with_write_repo, OrdHarness};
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

enum DriftAction<'a> {
    None,
    WriteFile(PathBuf, Vec<u8>),
    AppendOp(&'a OrdHarness),
}

struct PickerProbeReader<'a> {
    inner: Cursor<Vec<u8>>,
    repo_root: PathBuf,
    verified_unlocked: bool,
    drift: DriftAction<'a>,
    drifted: bool,
}

impl<'a> PickerProbeReader<'a> {
    fn new(input: &[u8], repo_root: PathBuf, drift: DriftAction<'a>) -> Self {
        Self {
            inner: Cursor::new(input.to_vec()),
            repo_root,
            verified_unlocked: false,
            drift,
            drifted: false,
        }
    }
}

impl Read for PickerProbeReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl BufRead for PickerProbeReader<'_> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if !self.verified_unlocked {
            self.verified_unlocked = true;
            // Must succeed because interactive picking never holds a repo lock.
            let write_repo = Repo::open(&self.repo_root, LockMode::Write)
                .expect("write lock must not be held during interactive operation picking");
            drop(write_repo);
        }
        if !self.drifted {
            self.drifted = true;
            match &self.drift {
                DriftAction::None => {}
                DriftAction::WriteFile(path, content) => {
                    fs::write(path, content)?;
                }
                DriftAction::AppendOp(ord) => {
                    with_write_repo(ord, |repo, idx, device| {
                        let v = current_view(repo, idx);
                        record(repo, idx, device, op_type::BRANCH, &v, &[], None).unwrap();
                    });
                }
            }
        }
        self.inner.fill_buf()
    }

    fn consume(&mut self, amt: usize) {
        self.inner.consume(amt);
    }
}

#[test]
fn undo_interactive_picker_lists_previews_selects_confirms_and_supports_yes() {
    let ord = OrdHarness::shared("op-picker-undo-basic");
    ok(ord.run_in_process(["init", "--no-git"]), "init");

    fs::write(ord.work().join("a.txt"), b"v1\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "first save"]), "save 1");
    fs::write(ord.work().join("a.txt"), b"v2\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "second save"]), "save 2");
    let save2_op = inspect_ops(&ord)
        .into_iter()
        .rev()
        .find(|op| op.op_type == op_type::SAVE)
        .unwrap();
    let save2_prefix: String = hex::encode(save2_op.op_id.digest())
        .chars()
        .take(8)
        .collect();

    fs::write(ord.work().join("a.txt"), b"v3\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "third save"]), "save 3");
    // Undo once (reverts the SAVE op so `(undone)` appears in the picker while wc stays v3).
    ok(ord.run_in_process(["undo"]), "undo latest save");
    assert_eq!(fs::read(ord.work().join("a.txt")).unwrap(), b"v3\n");

    // 1. Preview `s 4`, `d 4`, pick index `4` (save 2, whose input_view has v2), then decline `[y/N/d/s]`.
    let ops_before = inspect_ops(&ord).len();
    {
        let (_env, ctx, stdout, _stderr) = captured_ctx(&ord);
        let args = UndoArgs {
            interactive: true,
            ..UndoArgs::default()
        };
        let mut reader = PickerProbeReader::new(b"s 4\nd 4\n4\nn\n", ord.work(), DriftAction::None);
        undo_with_terminal_and_input_for_test(&args, &ctx, true, &mut reader).unwrap();
        assert!(reader.verified_unlocked);
        let rendered = String::from_utf8(stdout.take_bytes()).unwrap();
        assert!(rendered.contains("Select operation to undo"), "{rendered}");
        assert!(rendered.contains("1."), "{rendered}");
        assert!(rendered.contains("you "), "{rendered}");
        assert!(rendered.contains("(undone)"), "{rendered}");
        assert!(rendered.contains("second save"), "{rendered}");
        assert!(rendered.contains("1 file changed"), "{rendered}");
        assert!(rendered.contains("-v3"), "{rendered}");
        assert!(rendered.contains("+v2"), "{rendered}");
        assert!(
            rendered.contains("Undo these changes? [y/N/d/s]"),
            "{rendered}"
        );
        assert!(
            rendered.contains("not undoing; no changes applied"),
            "{rendered}"
        );
    }
    assert_eq!(inspect_ops(&ord).len(), ops_before);
    assert_eq!(fs::read(ord.work().join("a.txt")).unwrap(), b"v3\n");

    // 2. Select save2 by unique Op_ID prefix with `--yes` (skips `[y/N/d/s]` confirmation).
    {
        let (_env, ctx, stdout, _stderr) = captured_ctx(&ord);
        let args = UndoArgs {
            interactive: true,
            yes: true,
            ..UndoArgs::default()
        };
        let input_str = format!("{save2_prefix}\n");
        let mut reader =
            PickerProbeReader::new(input_str.as_bytes(), ord.work(), DriftAction::None);
        undo_with_terminal_and_input_for_test(&args, &ctx, true, &mut reader).unwrap();
        assert!(reader.verified_unlocked);
        let rendered = String::from_utf8(stdout.take_bytes()).unwrap();
        assert!(
            !rendered.contains("[y/N/d/s]"),
            "with --yes, confirmation prompt should be skipped:\n{rendered}"
        );
        assert!(rendered.contains("undid "), "{rendered}");
    }
    assert_eq!(fs::read(ord.work().join("a.txt")).unwrap(), b"v2\n");
    assert_eq!(inspect_ops(&ord).last().unwrap().op_type, op_type::UNDO);
}

#[test]
fn op_restore_interactive_picker_lists_previews_selects_confirms_and_supports_yes() {
    let ord = OrdHarness::shared("op-picker-restore-basic");
    ok(ord.run_in_process(["init", "--no-git"]), "init");

    fs::write(ord.work().join("a.txt"), b"alpha\n").unwrap();
    ok(
        ord.run_in_process(["save", "-m", "save alpha"]),
        "save alpha",
    );
    let alpha_op = inspect_ops(&ord)
        .into_iter()
        .rev()
        .find(|op| op.op_type == op_type::SAVE)
        .unwrap();
    let alpha_prefix: String = hex::encode(alpha_op.op_id.digest())
        .chars()
        .take(8)
        .collect();

    fs::write(ord.work().join("a.txt"), b"beta\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "save beta"]), "save beta");
    ok(
        ord.run_in_process(["branch", "create", "feat"]),
        "branch create feat",
    );

    // 1. Select alpha by prefix, confirm with `y` at `[y/N/d/s]`.
    {
        let (_env, ctx, stdout, _stderr) = captured_ctx(&ord);
        let args = OpRestoreArgs {
            interactive: true,
            ..OpRestoreArgs::default()
        };
        let input_str = format!("s 2\nd 2\n{alpha_prefix}\ny\n");
        let mut reader =
            PickerProbeReader::new(input_str.as_bytes(), ord.work(), DriftAction::None);
        op_restore_with_terminal_and_input_for_test(&args, &ctx, true, &mut reader).unwrap();
        assert!(reader.verified_unlocked);
        let rendered = String::from_utf8(stdout.take_bytes()).unwrap();
        assert!(
            rendered.contains("Select operation to restore"),
            "{rendered}"
        );
        assert!(rendered.contains("save alpha"), "{rendered}");
        assert!(rendered.contains("deleted feat"), "{rendered}");
        assert!(
            rendered.contains("Restore this operation? [y/N/d/s]"),
            "{rendered}"
        );
        assert!(rendered.contains("restored operation "), "{rendered}");
    }
    assert_eq!(fs::read(ord.work().join("a.txt")).unwrap(), b"alpha\n");
    assert_eq!(
        inspect_ops(&ord).last().unwrap().op_type,
        op_type::OP_RESTORE
    );

    // 2. Restore back to beta (now row 2 or 3) using `--yes` to bypass confirmation.
    let beta_op = inspect_ops(&ord)
        .into_iter()
        .rev()
        .find(|op| op.op_type == op_type::BRANCH)
        .unwrap();
    let beta_prefix: String = hex::encode(beta_op.op_id.digest())
        .chars()
        .take(8)
        .collect();
    {
        let (_env, ctx, stdout, _stderr) = captured_ctx(&ord);
        let args = OpRestoreArgs {
            interactive: true,
            yes: true,
            ..OpRestoreArgs::default()
        };
        let input_str = format!("{beta_prefix}\n");
        let mut reader =
            PickerProbeReader::new(input_str.as_bytes(), ord.work(), DriftAction::None);
        op_restore_with_terminal_and_input_for_test(&args, &ctx, true, &mut reader).unwrap();
        let rendered = String::from_utf8(stdout.take_bytes()).unwrap();
        assert!(!rendered.contains("[y/N/d/s]"), "{rendered}");
        assert!(rendered.contains("restored operation "), "{rendered}");
    }
    assert_eq!(fs::read(ord.work().join("a.txt")).unwrap(), b"beta\n");
}

#[test]
fn op_picker_paging_with_m_reveals_older_operations_for_undo_and_restore() {
    let ord = OrdHarness::shared("op-picker-paging");
    ok(ord.run_in_process(["init", "--no-git"]), "init");

    // Create 12 saves so >10 operations exist and paging is exercised.
    for i in 1..=12 {
        fs::write(ord.work().join("counter.txt"), format!("step-{i}\n")).unwrap();
        ok(
            ord.run_in_process(["save", "-m", &format!("step {i}")]),
            "save step",
        );
    }

    // `ord op restore -i`: press `m` to reveal page 2, then pick row 11.
    {
        let (_env, ctx, stdout, _stderr) = captured_ctx(&ord);
        let args = OpRestoreArgs {
            interactive: true,
            yes: true,
            ..OpRestoreArgs::default()
        };
        let mut reader = PickerProbeReader::new(b"m\n11\n", ord.work(), DriftAction::None);
        op_restore_with_terminal_and_input_for_test(&args, &ctx, true, &mut reader).unwrap();
        let rendered = String::from_utf8(stdout.take_bytes()).unwrap();
        assert!(rendered.contains("showing 1..10 of"), "{rendered}");
        assert!(rendered.contains("m (more)"), "{rendered}");
        assert!(rendered.contains("11."), "{rendered}");
        assert!(rendered.contains("restored operation "), "{rendered}");
    }
    assert_ne!(
        fs::read_to_string(ord.work().join("counter.txt")).unwrap(),
        "step-12\n"
    );

    // `ord undo -i`: press `m` to reveal page 2, then pick row 12.
    {
        let (_env, ctx, stdout, _stderr) = captured_ctx(&ord);
        let args = UndoArgs {
            interactive: true,
            yes: true,
            ..UndoArgs::default()
        };
        let mut reader = PickerProbeReader::new(b"m\n12\n", ord.work(), DriftAction::None);
        undo_with_terminal_and_input_for_test(&args, &ctx, true, &mut reader).unwrap();
        let rendered = String::from_utf8(stdout.take_bytes()).unwrap();
        assert!(rendered.contains("12."), "{rendered}");
        assert!(rendered.contains("undid "), "{rendered}");
    }
}

#[test]
fn op_picker_cancel_inputs_exit_cleanly_with_zero_repository_writes() {
    let ord = OrdHarness::shared("op-picker-cancel");
    ok(ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("a.txt"), b"v1\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "v1"]), "save v1");

    let snap_before = ord_store_snapshot(&ord);

    for cancel_input in [&b"q\n"[..], &b"\n"[..], &b""[..]] {
        {
            let (_env, ctx, stdout, _stderr) = captured_ctx(&ord);
            let args = UndoArgs {
                interactive: true,
                ..UndoArgs::default()
            };
            let mut reader = Cursor::new(cancel_input.to_vec());
            undo_with_terminal_and_input_for_test(&args, &ctx, true, &mut reader).unwrap();
            let rendered = String::from_utf8(stdout.take_bytes()).unwrap();
            assert!(
                rendered.contains("not undoing; no changes applied"),
                "{rendered}"
            );
        }
        assert_eq!(
            ord_store_snapshot(&ord),
            snap_before,
            "cancelled undo -i must not mutate .ord/"
        );

        {
            let (_env, ctx, stdout, _stderr) = captured_ctx(&ord);
            let args = OpRestoreArgs {
                interactive: true,
                ..OpRestoreArgs::default()
            };
            let mut reader = Cursor::new(cancel_input.to_vec());
            op_restore_with_terminal_and_input_for_test(&args, &ctx, true, &mut reader).unwrap();
            let rendered = String::from_utf8(stdout.take_bytes()).unwrap();
            assert!(
                rendered.contains("not restoring; no changes applied"),
                "{rendered}"
            );
        }
        assert_eq!(
            ord_store_snapshot(&ord),
            snap_before,
            "cancelled op restore -i must not mutate .ord/"
        );
    }
}

#[test]
fn op_picker_detects_working_copy_and_oplog_drift_for_undo_and_restore() {
    let ord = OrdHarness::shared("op-picker-drift");
    ok(ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("a.txt"), b"v1\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "v1"]), "save v1");
    fs::write(ord.work().join("a.txt"), b"v2\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "v2"]), "save v2");

    // 1. Working-copy drift during `ord undo -i`.
    let drift_file = ord.work().join("concurrent.txt");
    let ops_before = inspect_ops(&ord).len();
    {
        let (_env, ctx, _stdout, _stderr) = captured_ctx(&ord);
        let args = UndoArgs {
            interactive: true,
            yes: true,
            ..UndoArgs::default()
        };
        let mut reader = PickerProbeReader::new(
            b"1\n",
            ord.work(),
            DriftAction::WriteFile(drift_file.clone(), b"external\n".to_vec()),
        );
        let err = undo_with_terminal_and_input_for_test(&args, &ctx, true, &mut reader)
            .expect_err("wc drift during undo -i must fail");
        assert!(
            err.to_string().contains("changed during interactive undo"),
            "{err}"
        );
        assert!(reader.verified_unlocked);
    }
    assert_eq!(inspect_ops(&ord).len(), ops_before);
    fs::remove_file(&drift_file).unwrap();

    // 2. Working-copy drift during `ord op restore -i`.
    let ops_before = inspect_ops(&ord).len();
    {
        let (_env, ctx, _stdout, _stderr) = captured_ctx(&ord);
        let args = OpRestoreArgs {
            interactive: true,
            yes: true,
            ..OpRestoreArgs::default()
        };
        let mut reader = PickerProbeReader::new(
            b"1\n",
            ord.work(),
            DriftAction::WriteFile(drift_file.clone(), b"external\n".to_vec()),
        );
        let err = op_restore_with_terminal_and_input_for_test(&args, &ctx, true, &mut reader)
            .expect_err("wc drift during op restore -i must fail");
        assert!(
            err.to_string()
                .contains("changed during interactive op restore"),
            "{err}"
        );
        assert!(reader.verified_unlocked);
    }
    assert_eq!(inspect_ops(&ord).len(), ops_before);
    fs::remove_file(&drift_file).unwrap();

    // 3. Oplog drift (concurrent op appended) during `ord undo -i`.
    let ops_before = inspect_ops(&ord).len();
    {
        let (_env, ctx, _stdout, _stderr) = captured_ctx(&ord);
        let args = UndoArgs {
            interactive: true,
            yes: true,
            ..UndoArgs::default()
        };
        let mut reader = PickerProbeReader::new(b"1\n", ord.work(), DriftAction::AppendOp(&ord));
        let err = undo_with_terminal_and_input_for_test(&args, &ctx, true, &mut reader)
            .expect_err("oplog drift during undo -i must fail");
        assert!(
            err.to_string().contains("changed during interactive undo"),
            "{err}"
        );
    }
    // Only the simulated concurrent op was appended; no UNDO was recorded.
    assert_eq!(inspect_ops(&ord).len(), ops_before + 1);
    assert_ne!(inspect_ops(&ord).last().unwrap().op_type, op_type::UNDO);

    // 4. Oplog drift (concurrent op appended) during `ord op restore -i`.
    let ops_before = inspect_ops(&ord).len();
    {
        let (_env, ctx, _stdout, _stderr) = captured_ctx(&ord);
        let args = OpRestoreArgs {
            interactive: true,
            yes: true,
            ..OpRestoreArgs::default()
        };
        let mut reader = PickerProbeReader::new(b"1\n", ord.work(), DriftAction::AppendOp(&ord));
        let err = op_restore_with_terminal_and_input_for_test(&args, &ctx, true, &mut reader)
            .expect_err("oplog drift during op restore -i must fail");
        assert!(
            err.to_string()
                .contains("changed during interactive op restore"),
            "{err}"
        );
    }
    assert_eq!(inspect_ops(&ord).len(), ops_before + 1);
    assert_ne!(
        inspect_ops(&ord).last().unwrap().op_type,
        op_type::OP_RESTORE
    );
}

#[test]
fn op_picker_rejects_non_interactive_json_env_agent_run_and_non_tty_without_mutating() {
    let ord = OrdHarness::shared("op-picker-non-interactive");
    ok(ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("a.txt"), b"v1\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "v1"]), "save v1");

    let snap_before = ord_store_snapshot(&ord);

    // 1. CLI `--json` conflict fails non-zero without mutating `.ord/`.
    for argv in [
        &["undo", "-i", "--json"][..],
        &["--json", "undo", "-i"][..],
        &["op", "restore", "-i", "--json"][..],
        &["--json", "op", "restore", "-i"][..],
    ] {
        let out = ord.run_in_process(argv);
        assert_ne!(out.status.code(), Some(0), "expected failure for {argv:?}");
        assert_eq!(ord_store_snapshot(&ord), snap_before);
    }

    // 2. CLI `--non-interactive` and piped/non-TTY stdin fail with actionable hints.
    for (argv, expected_hint) in [
        (&["--non-interactive", "undo", "-i"][..], "--op <OP>"),
        (&["undo", "-i"][..], "--op <OP>"),
        (&["--non-interactive", "op", "restore", "-i"][..], "<OP>"),
        (&["op", "restore", "-i"][..], "<OP>"),
    ] {
        let out = ord.run_in_process(argv);
        assert_ne!(out.status.code(), Some(0), "expected failure for {argv:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains(expected_hint) && stderr.contains("--yes"),
            "expected hint mentioning {expected_hint} and --yes for {argv:?}, got:\n{stderr}"
        );
        assert_eq!(ord_store_snapshot(&ord), snap_before);
    }

    // 3. `ORD_NON_INTERACTIVE=1`, active agent run, programmatic `--json`, and `is_terminal=false`.
    let cases: &[(&str, bool, bool, bool, bool)] = &[
        // (label, is_terminal, set_env_non_interactive, set_agent_run, set_json)
        ("non-tty", false, false, false, false),
        ("env-non-interactive", true, true, false, false),
        ("active-agent-run", true, false, true, false),
        ("json-context", true, false, false, true),
    ];

    for &(label, is_terminal, env_ni, agent_run, as_json) in cases {
        let (mut env, mut ctx, _stdout, _stderr) = captured_ctx(&ord);
        if env_ni {
            env.set("ORD_NON_INTERACTIVE", "1");
        }
        if agent_run {
            env.set("ORD_AGENT_RUN", "0123456789abcdef0123456789abcdef");
            ctx = RunContext::resolve_from(&ord.work(), &[], None).unwrap();
        }
        if as_json {
            ctx = ctx.with_json(true);
        }

        let undo_args = UndoArgs {
            interactive: true,
            ..UndoArgs::default()
        };
        let mut input = Cursor::new(b"1\n".to_vec());
        let err = undo_with_terminal_and_input_for_test(&undo_args, &ctx, is_terminal, &mut input)
            .expect_err(&format!("undo -i must reject {label}"));
        match err {
            CliError::InteractiveRequired { hint, .. } => {
                assert!(
                    hint.contains("--op <OP>") && hint.contains("--yes"),
                    "{label}: unexpected hint: {hint}"
                );
            }
            other => panic!("{label}: expected InteractiveRequired, got {other:?}"),
        }

        let restore_args = OpRestoreArgs {
            interactive: true,
            ..OpRestoreArgs::default()
        };
        let mut input = Cursor::new(b"1\n".to_vec());
        let err = op_restore_with_terminal_and_input_for_test(
            &restore_args,
            &ctx,
            is_terminal,
            &mut input,
        )
        .expect_err(&format!("op restore -i must reject {label}"));
        match err {
            CliError::InteractiveRequired { hint, .. } => {
                assert!(
                    hint.contains("<OP>") && hint.contains("--yes"),
                    "{label}: unexpected hint: {hint}"
                );
            }
            other => panic!("{label}: expected InteractiveRequired, got {other:?}"),
        }
        assert_eq!(ord_store_snapshot(&ord), snap_before);
    }
}
