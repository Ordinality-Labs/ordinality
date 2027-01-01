//! CLI integration tests for `ord agent review`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Cursor, Read};
use std::path::PathBuf;

use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::test_env::EnvGuard;
use pqvcs_cli::wc::scan;
use pqvcs_cli::{commands::RunContext, keys::Signer};
use pqvcs_cli_agent::commands::agent::{
    agent_review_with_terminal_and_input_for_test, AgentReviewArgs,
};
use pqvcs_cli_test_support::{
    agent_signer as build_agent_signer, current_view, init_repo, ok_output as ok, stdout,
    with_write_repo, write_work as write, OrdHarness,
};
use pqvcs_kernel::record::op_type;

fn agent_signer(repo: &Repo, device: &Signer, run: [u8; 16], workload: &[u8]) -> Signer {
    build_agent_signer(repo, device, run, workload, true)
}

fn snapshot_work(repo: &Repo, idx: &mut OpIndex, signer: &Signer) {
    let scan::RevisionScan { changed, state, .. } = scan::scan_revision(repo, idx, &[]).unwrap();
    if let Some((view, rev)) = changed {
        record(repo, idx, signer, op_type::SNAPSHOT, &view, &[rev], None).unwrap();
    }
    state.save(repo).unwrap();
}

fn create_active_file(ord: &OrdHarness, run: &[u8; 16], lock: bool) -> File {
    let dir = ord.work().join(".ord/runs").join(hex::encode(run));
    fs::create_dir_all(&dir).unwrap();
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("active"))
        .unwrap();
    if lock {
        file.try_lock().unwrap();
    }
    file
}

fn review_ctx(ord: &OrdHarness) -> (EnvGuard, RunContext) {
    let mut env = EnvGuard::new();
    env.set("ORD_KEY_DIR", ord.key_dir());
    env.set("ORD_ALLOW_UNENCRYPTED_KEY", "1");
    let ctx = RunContext::resolve_from(&ord.work(), &[], None).unwrap();
    (env, ctx)
}

fn op_count(ord: &OrdHarness) -> usize {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    idx.ops().len()
}

#[test]
fn agent_review_selective_hunks_split_and_save_promotion() {
    let ord = OrdHarness::shared("agent-review-split-save");
    init_repo(&ord);

    // Base file with lines separated by 1 context line so edits form a compound hunk.
    write(
        &ord,
        "parser.rs",
        b"fn a() { 1 }\n// keep context\nfn b() { 2 }\n",
    );
    ok(ord.run_in_process(["save", "-m", "base"]));

    let run_id = [0xaa; 16];
    let start_op_id = with_write_repo(&ord, |repo, idx, device| {
        let agent = agent_signer(repo, device, run_id, b"local:coder");
        let v = current_view(repo, idx);
        let start = record(repo, idx, &agent, op_type::RUN_START, &v, &[], None).unwrap();
        // Compound hunk in parser.rs + unwanted debug.txt + wanted keep.txt.
        write(
            &ord,
            "parser.rs",
            b"fn a() { 42 }\n// keep context\nfn b() { 999 }\n",
        );
        write(&ord, "debug.txt", b"temporary debug output\n");
        write(&ord, "keep.txt", b"useful helper\n");
        snapshot_work(repo, idx, &agent);
        let v = current_view(repo, idx);
        record(repo, idx, &agent, op_type::RUN_END, &v, &[], None).unwrap();
        start
    });

    // Alphabetical order: debug.txt (reject), keep.txt (accept), parser.rs (split -> accept 1st, reject 2nd).
    {
        let (_env, ctx) = review_ctx(&ord);
        let args = AgentReviewArgs {
            run: "aaaa".to_owned(),
            exclude: Vec::new(),
            save: true,
            message: Some("feat: add parser".to_owned()),
            dry_run: false,
            paths: Vec::new(),
        };
        let mut input = Cursor::new(b"n\ny\ns\ny\nn\n".to_vec());
        agent_review_with_terminal_and_input_for_test(&args, &ctx, true, &mut input).unwrap();
    }

    assert!(
        !ord.work().join("debug.txt").exists(),
        "rejected new file debug.txt should be removed"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("keep.txt")).unwrap(),
        "useful helper\n"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("parser.rs")).unwrap(),
        "fn a() { 42 }\n// keep context\nfn b() { 2 }\n"
    );

    // Verify oplog has Device-signed UNDO_RUN referencing start_op_id and Device-signed SAVE,
    // while original Agent_Key operations remain intact.
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let ops = idx.ops();
        let undo_op = ops
            .iter()
            .find(|op| op.op_type == op_type::UNDO_RUN)
            .expect("UNDO_RUN should be recorded");
        assert_eq!(undo_op.second_input.as_ref(), Some(&start_op_id));
        assert!(
            undo_op.run.is_none(),
            "UNDO_RUN must be signed by human Device_Key"
        );

        let save_op = ops.last().expect("SAVE should be the latest op");
        assert_eq!(save_op.op_type, op_type::SAVE);
        assert!(
            save_op.run.is_none(),
            "SAVE must be signed by human Device_Key"
        );

        assert!(
            ops.iter().any(|op| op.run.as_deref() == Some(&run_id[..])),
            "original Agent_Key run ops must remain intact"
        );
    }

    // Offline verification and provenance must pass.
    ok(ord.run_in_process(["verify"]));
    let prov = stdout(&ok(ord.run_in_process(["provenance", "@-"])));
    assert!(
        !prov.is_empty(),
        "ord provenance should emit attribution summary"
    );
}

#[test]
fn agent_review_accept_all_skips_undo_run_and_records_save() {
    let ord = OrdHarness::shared("agent-review-accept-all");
    init_repo(&ord);

    write(&ord, "lib.rs", b"fn one() {}\n");
    ok(ord.run_in_process(["save", "-m", "init lib"]));

    let run_id = [0xbb; 16];
    with_write_repo(&ord, |repo, idx, device| {
        let agent = agent_signer(repo, device, run_id, b"local:coder");
        let v = current_view(repo, idx);
        record(repo, idx, &agent, op_type::RUN_START, &v, &[], None).unwrap();
        write(&ord, "lib.rs", b"fn one() {}\nfn two() {}\n");
        snapshot_work(repo, idx, &agent);
        let v = current_view(repo, idx);
        record(repo, idx, &agent, op_type::RUN_END, &v, &[], None).unwrap();
    });

    {
        let (_env, ctx) = review_ctx(&ord);
        let args = AgentReviewArgs {
            run: "bbbb".to_owned(),
            exclude: Vec::new(),
            save: false,
            message: Some("feat: keep all".to_owned()),
            dry_run: false,
            paths: Vec::new(),
        };
        let mut input = Cursor::new(b"y\n".to_vec());
        agent_review_with_terminal_and_input_for_test(&args, &ctx, true, &mut input).unwrap();
    }

    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    assert!(
        !idx.ops().iter().any(|op| op.op_type == op_type::UNDO_RUN),
        "accepting every change must skip recording UNDO_RUN"
    );
    assert_eq!(idx.ops().last().unwrap().op_type, op_type::SAVE);
    ok(ord.run_in_process(["verify"]));
}

#[test]
fn agent_review_handles_later_human_edits_via_merge_and_conflict() {
    let ord = OrdHarness::shared("agent-review-later-edits");
    init_repo(&ord);

    let base: String = (1..=10).map(|i| format!("line {i}\n")).collect();
    write(&ord, "merge.txt", base.as_bytes());
    write(&ord, "conflict.txt", b"original\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    let run_id = [0xcc; 16];
    with_write_repo(&ord, |repo, idx, device| {
        let agent = agent_signer(repo, device, run_id, b"local:coder");
        let v = current_view(repo, idx);
        record(repo, idx, &agent, op_type::RUN_START, &v, &[], None).unwrap();

        let agent_merge =
            base.replacen("line 1\n", "AGENT_ONE\n", 1)
                .replacen("line 10\n", "AGENT_TEN\n", 1);
        write(&ord, "merge.txt", agent_merge.as_bytes());
        write(&ord, "conflict.txt", b"agent edit\n");
        snapshot_work(repo, idx, &agent);
        let v = current_view(repo, idx);
        record(repo, idx, &agent, op_type::RUN_END, &v, &[], None).unwrap();
    });

    // Later human edits:
    // - Non-overlapping edit on line 5 of merge.txt.
    // - Overlapping edit on conflict.txt.
    let human_merge = base
        .replacen("line 1\n", "AGENT_ONE\n", 1)
        .replacen("line 5\n", "HUMAN_FIVE\n", 1)
        .replacen("line 10\n", "AGENT_TEN\n", 1);
    write(&ord, "merge.txt", human_merge.as_bytes());
    write(&ord, "conflict.txt", b"human edit\n");
    ok(ord.run_in_process(["save", "-m", "later human edits"]));

    // Review: conflict.txt (reject -> conflict), merge.txt (accept hunk 1, reject hunk 2 -> clean 3-way merge).
    {
        let (_env, ctx) = review_ctx(&ord);
        let args = AgentReviewArgs {
            run: "cccc".to_owned(),
            exclude: Vec::new(),
            save: false,
            message: None,
            dry_run: false,
            paths: Vec::new(),
        };
        let mut input = Cursor::new(b"n\ny\nn\n".to_vec());
        agent_review_with_terminal_and_input_for_test(&args, &ctx, true, &mut input).unwrap();
    }

    let merged = fs::read_to_string(ord.work().join("merge.txt")).unwrap();
    assert!(
        merged.contains("AGENT_ONE\n"),
        "accepted hunk 1 must stay:\n{merged}"
    );
    assert!(
        merged.contains("HUMAN_FIVE\n"),
        "later human edit must stay:\n{merged}"
    );
    assert!(
        merged.contains("line 10\n"),
        "rejected hunk 2 must revert:\n{merged}"
    );
    assert!(
        !merged.contains("AGENT_TEN\n"),
        "rejected hunk 2 must not remain:\n{merged}"
    );

    let resolve_list = stdout(&ok(ord.run_in_process(["resolve", "--list"])));
    assert!(
        resolve_list.contains("conflict.txt"),
        "overlapping later edit must record a first-class conflict, got: {resolve_list}"
    );
    ok(ord.run_in_process(["verify"]));
}

/// Reader that mutates a working-copy file while waiting for user input to simulate drift.
struct DriftingInput {
    inner: Cursor<Vec<u8>>,
    drift_path: PathBuf,
    drifted: bool,
}

impl Read for DriftingInput {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl BufRead for DriftingInput {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if !self.drifted {
            self.drifted = true;
            fs::write(&self.drift_path, b"concurrent external edit\n")?;
        }
        self.inner.fill_buf()
    }

    fn consume(&mut self, amt: usize) {
        self.inner.consume(amt);
    }
}

#[test]
fn agent_review_quit_abort_and_drift_leave_repo_unchanged() {
    let ord = OrdHarness::shared("agent-review-abort-drift");
    init_repo(&ord);

    write(&ord, "file.txt", b"before\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    let run_id = [0xdd; 16];
    with_write_repo(&ord, |repo, idx, device| {
        let agent = agent_signer(repo, device, run_id, b"local:coder");
        let v = current_view(repo, idx);
        record(repo, idx, &agent, op_type::RUN_START, &v, &[], None).unwrap();
        write(&ord, "file.txt", b"after\n");
        snapshot_work(repo, idx, &agent);
        let v = current_view(repo, idx);
        record(repo, idx, &agent, op_type::RUN_END, &v, &[], None).unwrap();
    });

    let ops_before = op_count(&ord);

    // 1. Aborting with `q` leaves oplog and working copy untouched.
    {
        let (_env, ctx) = review_ctx(&ord);
        let args = AgentReviewArgs {
            run: "dddd".to_owned(),
            exclude: Vec::new(),
            save: true,
            message: Some("should not save".to_owned()),
            dry_run: false,
            paths: Vec::new(),
        };
        let mut input = Cursor::new(b"q\n".to_vec());
        agent_review_with_terminal_and_input_for_test(&args, &ctx, true, &mut input).unwrap();
    }
    assert_eq!(
        op_count(&ord),
        ops_before,
        "aborting with q must not modify oplog"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("file.txt")).unwrap(),
        "after\n"
    );

    // 2. Drift during prompting fails closed with retry message and leaves oplog untouched.
    {
        let (_env, ctx) = review_ctx(&ord);
        let args = AgentReviewArgs {
            run: "dddd".to_owned(),
            exclude: Vec::new(),
            save: false,
            message: None,
            dry_run: false,
            paths: Vec::new(),
        };
        let mut input = DriftingInput {
            inner: Cursor::new(b"n\n".to_vec()),
            drift_path: ord.work().join("file.txt"),
            drifted: false,
        };
        let err = agent_review_with_terminal_and_input_for_test(&args, &ctx, true, &mut input)
            .expect_err("drift during prompting must fail closed");
        let msg = err.to_string();
        assert!(
            msg.contains("please retry"),
            "drift error should include retry guidance, got: {msg}"
        );
    }
    assert_eq!(
        op_count(&ord),
        ops_before,
        "drift failure must not append any operation to oplog"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("file.txt")).unwrap(),
        "concurrent external edit\n",
        "drift failure must not overwrite concurrent working-copy edit"
    );
}

#[test]
fn agent_review_dry_run_json_active_refusal_and_non_interactive_fail_closed() {
    let ord = OrdHarness::shared("agent-review-cli-guards");
    init_repo(&ord);

    write(&ord, "a.txt", b"a1\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    let finished_run = [0xee; 16];
    let active_run = [0xef; 16];

    with_write_repo(&ord, |repo, idx, device| {
        let a1 = agent_signer(repo, device, finished_run, b"local:coder");
        let v = current_view(repo, idx);
        record(repo, idx, &a1, op_type::RUN_START, &v, &[], None).unwrap();
        write(&ord, "a.txt", b"a2\n");
        write(&ord, "b.txt", b"new file\n");
        snapshot_work(repo, idx, &a1);
        let v = current_view(repo, idx);
        record(repo, idx, &a1, op_type::RUN_END, &v, &[], None).unwrap();

        let a2 = agent_signer(repo, device, active_run, b"local:active-bot");
        let v = current_view(repo, idx);
        record(repo, idx, &a2, op_type::RUN_START, &v, &[], None).unwrap();
    });
    let _active_lock = create_active_file(&ord, &active_run, true);

    let ops_before = op_count(&ord);

    // 1. `--dry-run` human output lists files and counts without mutating oplog.
    let dry_human = stdout(&ok(ord.run_in_process([
        "agent",
        "review",
        "eeee",
        "--dry-run",
    ])));
    assert!(
        dry_human.contains("a.txt"),
        "expected a.txt in dry-run:\n{dry_human}"
    );
    assert!(
        dry_human.contains("b.txt"),
        "expected b.txt in dry-run:\n{dry_human}"
    );
    assert_eq!(op_count(&ord), ops_before);

    // 2. `--dry-run --json --exclude b.txt` emits JSON envelope with only a.txt.
    let dry_json = stdout(&ok(ord.run_in_process([
        "agent",
        "review",
        "eeee",
        "--dry-run",
        "--json",
        "--exclude",
        "b.txt",
    ])));
    assert!(
        dry_json.contains("\"command\":\"agent review\""),
        "{dry_json}"
    );
    assert!(dry_json.contains("\"dry_run\":true"), "{dry_json}");
    assert!(dry_json.contains("\"file_count\":1"), "{dry_json}");
    assert!(dry_json.contains("\"path\":\"a.txt\""), "{dry_json}");
    assert!(!dry_json.contains("\"path\":\"b.txt\""), "{dry_json}");
    assert_eq!(op_count(&ord), ops_before);

    // 3. `--json` without `--dry-run` fails closed.
    let json_no_dry = ord.run_in_process(["agent", "review", "eeee", "--json"]);
    assert_ne!(json_no_dry.status.code(), Some(0));

    // 4. Non-interactive terminal fails closed.
    {
        let (_env, ctx) = review_ctx(&ord);
        let args = AgentReviewArgs {
            run: "eeee".to_owned(),
            exclude: Vec::new(),
            save: false,
            message: None,
            dry_run: false,
            paths: Vec::new(),
        };
        let mut input = Cursor::new(Vec::new());
        let err = agent_review_with_terminal_and_input_for_test(&args, &ctx, false, &mut input)
            .expect_err("non-interactive terminal must fail closed");
        assert!(err.to_string().contains("interactive terminal"), "{err}");
    }

    // 5. Active run is refused.
    let active_out = ord.run_in_process(["agent", "review", "efef", "--dry-run"]);
    assert_ne!(active_out.status.code(), Some(0));
    let active_err = String::from_utf8_lossy(&active_out.stderr);
    assert!(
        active_err.contains("still active"),
        "active run should be refused, got: {active_err}"
    );
}

#[test]
fn agent_review_save_rejects_empty_diff_with_nothing_to_save() {
    let ord = OrdHarness::shared("agent-review-save-empty-diff");
    init_repo(&ord);

    write(&ord, "file.txt", b"base\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    let run_id = [0xf1; 16];
    with_write_repo(&ord, |repo, idx, device| {
        let agent = agent_signer(repo, device, run_id, b"local:coder");
        let v = current_view(repo, idx);
        record(repo, idx, &agent, op_type::RUN_START, &v, &[], None).unwrap();
        write(&ord, "file.txt", b"agent change\n");
        snapshot_work(repo, idx, &agent);
        let v = current_view(repo, idx);
        record(repo, idx, &agent, op_type::RUN_END, &v, &[], None).unwrap();
    });

    // Reject all hunks with `--save` -> working copy matches parent tree,
    // so UNDO_RUN is recorded, no SAVE is recorded, and NothingToSave is returned.
    {
        let (_env, ctx) = review_ctx(&ord);
        let args = AgentReviewArgs {
            run: "f1f1".to_owned(),
            exclude: Vec::new(),
            save: true,
            message: Some("should not record empty save".to_owned()),
            dry_run: false,
            paths: Vec::new(),
        };
        let mut input = Cursor::new(b"n\n".to_vec());
        let err = agent_review_with_terminal_and_input_for_test(&args, &ctx, true, &mut input)
            .expect_err("rejecting all hunks with --save must fail with NothingToSave");
        match err {
            pqvcs_cli::error::CliError::RecordedThenFailed { source, .. } => {
                assert!(
                    matches!(*source, pqvcs_cli::error::CliError::NothingToSave),
                    "expected NothingToSave inside RecordedThenFailed, got: {source:?}"
                );
            }
            other => panic!("expected RecordedThenFailed(NothingToSave), got: {other:?}"),
        }
    }

    assert_eq!(
        fs::read_to_string(ord.work().join("file.txt")).unwrap(),
        "base\n"
    );
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    assert_eq!(
        idx.ops().last().unwrap().op_type,
        op_type::UNDO_RUN,
        "UNDO_RUN should be recorded without a trailing SAVE"
    );
    assert_eq!(
        idx.ops()
            .iter()
            .filter(|op| op.op_type == op_type::SAVE)
            .count(),
        1,
        "only the initial base SAVE should exist"
    );
    ok(ord.run_in_process(["verify"]));
}

#[test]
fn agent_review_save_conflict_returns_integrate_when_sync_succeeds() {
    let ord = OrdHarness::shared("agent-review-save-conflict-ok");
    init_repo(&ord);

    write(&ord, "conflict.txt", b"original\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    let run_id = [0xf2; 16];
    with_write_repo(&ord, |repo, idx, device| {
        let agent = agent_signer(repo, device, run_id, b"local:coder");
        let v = current_view(repo, idx);
        record(repo, idx, &agent, op_type::RUN_START, &v, &[], None).unwrap();
        write(&ord, "conflict.txt", b"agent edit\n");
        snapshot_work(repo, idx, &agent);
        let v = current_view(repo, idx);
        record(repo, idx, &agent, op_type::RUN_END, &v, &[], None).unwrap();
    });

    write(&ord, "conflict.txt", b"human edit\n");
    ok(ord.run_in_process(["save", "-m", "human edit"]));

    {
        let (_env, ctx) = review_ctx(&ord);
        let args = AgentReviewArgs {
            run: "f2f2".to_owned(),
            exclude: Vec::new(),
            save: true,
            message: Some("should not save on conflict".to_owned()),
            dry_run: false,
            paths: Vec::new(),
        };
        let mut input = Cursor::new(b"n\n".to_vec());
        let err = agent_review_with_terminal_and_input_for_test(&args, &ctx, true, &mut input)
            .expect_err("conflict during --save must return Integrate error");
        assert!(
            matches!(err, pqvcs_cli::error::CliError::Integrate(ref msg) if msg.contains("ord resolve")),
            "expected CliError::Integrate with resolve guidance, got: {err:?}"
        );
    }

    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    assert_eq!(idx.ops().last().unwrap().op_type, op_type::UNDO_RUN);
}

#[cfg(unix)]
#[test]
fn agent_review_save_conflict_propagates_bridge_sync_error_as_recorded_then_failed() {
    use pqvcs_cli::commands::save::{id_prefix, record_save_commit};
    use pqvcs_cli_test_support::git::init_git;
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::history::Change;
    use pqvcs_kernel::store::ObjectStore;

    let ord = OrdHarness::shared("agent-review-save-conflict-sync-err");
    init_git(&ord, "false");
    ok(ord.run_in_process(["init"]));

    write(&ord, "conflict.txt", b"original\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    let run_id = [0xf3; 16];
    with_write_repo(&ord, |repo, idx, device| {
        let agent = agent_signer(repo, device, run_id, b"local:coder");
        let v = current_view(repo, idx);
        record(repo, idx, &agent, op_type::RUN_START, &v, &[], None).unwrap();
        write(&ord, "conflict.txt", b"agent edit\n");
        snapshot_work(repo, idx, &agent);
        let v = current_view(repo, idx);
        record(repo, idx, &agent, op_type::RUN_END, &v, &[], None).unwrap();

        // Record a later human SAVE without running colocated Git export so
        // `finish_with_context` must export to Git after `UNDO_RUN`.
        write(&ord, "conflict.txt", b"human edit\n");
        snapshot_work(repo, idx, device);
        let v = current_view(repo, idx);
        let wc_rev = repo.workspace_working_copy(&v).unwrap().clone();
        let wc_change = Change::decode(&repo.store().get(&wc_rev).unwrap()).unwrap();
        record_save_commit(repo, idx, device, &v, &wc_rev, &wc_change, b"human edit").unwrap();
    });

    // Block colocated Git ref updates during `finish_with_context` without tripping
    // `refuse_git_in_progress`, so UNDO_RUN is recorded and bridge sync fails.
    let ref_lock = ord.work().join(".git/refs/heads/main.lock");
    fs::write(&ref_lock, b"locked").unwrap();

    let err = {
        let (_env, ctx) = review_ctx(&ord);
        let args = AgentReviewArgs {
            run: "f3f3".to_owned(),
            exclude: Vec::new(),
            save: true,
            message: Some("should not save".to_owned()),
            dry_run: false,
            paths: Vec::new(),
        };
        let mut input = Cursor::new(b"n\n".to_vec());
        agent_review_with_terminal_and_input_for_test(&args, &ctx, true, &mut input)
            .expect_err("bridge sync failure on conflict must propagate")
    };
    let _ = fs::remove_file(&ref_lock);

    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let undo_op = idx
        .ops()
        .iter()
        .rev()
        .find(|op| op.op_type == op_type::UNDO_RUN)
        .expect("UNDO_RUN should be recorded");

    match err {
        pqvcs_cli::error::CliError::RecordedThenFailed { op, .. } => {
            assert_eq!(
                op,
                id_prefix(&undo_op.op_id),
                "RecordedThenFailed must report the recorded UNDO_RUN op ID"
            );
        }
        other => panic!("expected RecordedThenFailed on bridge sync error, got: {other:?}"),
    }
}

#[cfg(unix)]
#[test]
fn agent_review_save_without_message_opens_editor_unlocked_and_handles_abort_and_drift() {
    use std::os::unix::fs::PermissionsExt;

    use pqvcs_cli_test_support::TestDir;
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::history::Change;
    use pqvcs_kernel::store::ObjectStore;

    let ord = OrdHarness::shared("agent-review-save-editor");
    init_repo(&ord);

    write(&ord, "lib.rs", b"fn one() {}\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    let run_id = [0xf4; 16];
    with_write_repo(&ord, |repo, idx, device| {
        let agent = agent_signer(repo, device, run_id, b"local:coder");
        let v = current_view(repo, idx);
        record(repo, idx, &agent, op_type::RUN_START, &v, &[], None).unwrap();
        write(&ord, "lib.rs", b"fn one() {}\nfn two() {}\n");
        snapshot_work(repo, idx, &agent);
        let v = current_view(repo, idx);
        record(repo, idx, &agent, op_type::RUN_END, &v, &[], None).unwrap();
    });

    let helper_dir = TestDir::new("agent-review-editor-helpers");

    // 1. Empty editor message aborts save without recording a SAVE op.
    let empty_editor = helper_dir.path().join("empty-editor.sh");
    fs::write(
        &empty_editor,
        "#!/bin/sh\nprintf '# comment only\\n' > \"$1\"\n",
    )
    .unwrap();
    fs::set_permissions(&empty_editor, fs::Permissions::from_mode(0o755)).unwrap();

    let ops_before = op_count(&ord);
    {
        let (mut env, ctx) = review_ctx(&ord);
        env.remove("VISUAL");
        env.set("EDITOR", empty_editor.as_os_str());
        let args = AgentReviewArgs {
            run: "f4f4".to_owned(),
            exclude: Vec::new(),
            save: true,
            message: None,
            dry_run: false,
            paths: Vec::new(),
        };
        let mut input = Cursor::new(b"y\n".to_vec());
        let err = agent_review_with_terminal_and_input_for_test(&args, &ctx, true, &mut input)
            .expect_err("empty editor message must abort save");
        assert!(
            matches!(err, pqvcs_cli::error::CliError::Editor(ref m) if m.contains("empty description")),
            "expected empty description editor error, got: {err:?}"
        );
    }
    assert_eq!(
        op_count(&ord),
        ops_before,
        "empty editor abort must not record a SAVE op"
    );

    // 2. Non-zero editor exit aborts save without recording a SAVE op.
    let fail_editor = helper_dir.path().join("fail-editor.sh");
    fs::write(&fail_editor, "#!/bin/sh\nexit 1\n").unwrap();
    fs::set_permissions(&fail_editor, fs::Permissions::from_mode(0o755)).unwrap();
    {
        let (mut env, ctx) = review_ctx(&ord);
        env.remove("VISUAL");
        env.set("EDITOR", fail_editor.as_os_str());
        let args = AgentReviewArgs {
            run: "f4f4".to_owned(),
            exclude: Vec::new(),
            save: true,
            message: None,
            dry_run: false,
            paths: Vec::new(),
        };
        let mut input = Cursor::new(b"y\n".to_vec());
        let err = agent_review_with_terminal_and_input_for_test(&args, &ctx, true, &mut input)
            .expect_err("failing editor must abort save");
        assert!(
            matches!(err, pqvcs_cli::error::CliError::Editor(_)),
            "expected editor error, got: {err:?}"
        );
    }
    assert_eq!(op_count(&ord), ops_before);

    // 3. Working-copy drift while editor is open aborts save without recording a SAVE op.
    let drift_editor = helper_dir.path().join("drift-editor.sh");
    let lib_path = ord.work().join("lib.rs");
    fs::write(
        &drift_editor,
        format!(
            "#!/bin/sh\nprintf 'drifted\\n' > '{}'\nprintf 'feat: drifted\\n' > \"$1\"\n",
            lib_path.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&drift_editor, fs::Permissions::from_mode(0o755)).unwrap();
    {
        let (mut env, ctx) = review_ctx(&ord);
        env.remove("VISUAL");
        env.set("EDITOR", drift_editor.as_os_str());
        let args = AgentReviewArgs {
            run: "f4f4".to_owned(),
            exclude: Vec::new(),
            save: true,
            message: None,
            dry_run: false,
            paths: Vec::new(),
        };
        let mut input = Cursor::new(b"y\n".to_vec());
        let err = agent_review_with_terminal_and_input_for_test(&args, &ctx, true, &mut input)
            .expect_err("working-copy drift during editor must abort save");
        assert!(
            err.to_string().contains("please retry"),
            "expected drift retry error, got: {err}"
        );
    }
    assert_eq!(op_count(&ord), ops_before);
    // Restore lib.rs to the reviewed content before testing the happy path.
    write(&ord, "lib.rs", b"fn one() {}\nfn two() {}\n");

    // 4. Happy path: editor verifies `.ord/lock` is unlocked while open and records SAVE with message.
    let lock_path = ord.work().join(".ord/lock");
    let ok_editor = helper_dir.path().join("ok-editor.sh");
    fs::write(
        &ok_editor,
        format!(
            "#!/bin/sh\npython3 -c \"import fcntl, sys; f = open(sys.argv[1], 'r+'); fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB); fcntl.flock(f.fileno(), fcntl.LOCK_UN)\" '{}' || exit 42\nprintf 'feat: editor described save\\n' > \"$1\"\n",
            lock_path.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&ok_editor, fs::Permissions::from_mode(0o755)).unwrap();

    {
        let (mut env, ctx) = review_ctx(&ord);
        env.remove("VISUAL");
        env.set("EDITOR", ok_editor.as_os_str());
        let args = AgentReviewArgs {
            run: "f4f4".to_owned(),
            exclude: Vec::new(),
            save: true,
            message: None,
            dry_run: false,
            paths: Vec::new(),
        };
        let mut input = Cursor::new(b"y\n".to_vec());
        agent_review_with_terminal_and_input_for_test(&args, &ctx, true, &mut input).unwrap();
    }

    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let save_op = idx.ops().last().expect("SAVE should be recorded");
    assert_eq!(save_op.op_type, op_type::SAVE);
    let saved_rev = save_op
        .created
        .first()
        .expect("SAVE should create revision");
    let saved_change = Change::decode(&repo.store().get(saved_rev).unwrap()).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&saved_change.description),
        "feat: editor described save"
    );
    ok(ord.run_in_process(["verify"]));
}
