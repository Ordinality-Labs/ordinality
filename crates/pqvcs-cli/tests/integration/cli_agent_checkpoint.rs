//! Integration tests for run-scoped agent checkpoints, rollback, and bounded undo.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::process::Output;

use pqvcs_cli::keys::{publish_delegation, Signer};
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::KeyPair;
use pqvcs_kernel::record::{op_type, ActionType, DelegationRecord, DelegationScope, SignedRecord};

use pqvcs_cli_test_support::{current_view, init_repo, with_write_repo, OrdHarness};

fn run_agent<I, S>(ord: &OrdHarness, args: I, run_hex: &str, key_text: &str) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let env = [
        ("ORD_AGENT_RUN", Some(OsStr::new(run_hex))),
        ("ORD_AGENT_KEY", Some(OsStr::new(key_text))),
    ];
    ord.run_in_process_with_env(&ord.work(), args, &env)
}

/// Starts an active agent run in the repo and returns `(run_hex, secret_key_text, active_lock_file)`.
fn start_active_agent_run(
    ord: &OrdHarness,
    run: [u8; 16],
    patterns: Vec<Vec<u8>>,
) -> (String, String, File) {
    let run_hex = hex::encode(run);
    let mut secret_text = String::new();
    with_write_repo(ord, |repo, idx, device| {
        let Signer::Device(device_key) = device else {
            panic!("expected device signer");
        };
        let profile = repo.config().profile;
        let (agent_key, secret) = KeyPair::generate_exportable(profile).unwrap();
        secret_text = secret.to_text().unwrap().as_str().to_owned();
        let now = SystemClock.now();
        let delegation = DelegationRecord {
            delegator: device_key.key_id(),
            agent_public_key: agent_key.public().clone(),
            workload: b"local:checkpoint-bot".to_vec(),
            agent_run: run.to_vec(),
            scopes: vec![DelegationScope {
                repository: repo.config().repository.to_vec(),
                patterns,
                actions: vec![ActionType::Land],
            }],
            not_before: now.saturating_sub(1_000),
            expiry: now.saturating_add(3_600_000),
        };
        let signed = SignedRecord::sign(&delegation, device_key, profile).unwrap();
        publish_delegation(repo, &run, &signed, device_key.public()).unwrap();
        let agent = Signer::Agent {
            key: agent_key,
            delegation_id: signed.entry_id(repo.config().hash),
            delegation: signed,
            run,
        };
        let view = current_view(repo, idx);
        record(repo, idx, &agent, op_type::RUN_START, &view, &[], None).unwrap();
    });

    let dir = ord.work().join(".ord/runs").join(&run_hex);
    fs::create_dir_all(&dir).unwrap();
    let active = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("active"))
        .unwrap();
    active.try_lock().unwrap();
    (run_hex, secret_text, active)
}

fn read_ops(ord: &OrdHarness) -> Vec<(u64, String)> {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    idx.ops()
        .iter()
        .map(|op| (op.op_type, op.op_id.render()))
        .collect()
}

fn saved_revision_count(ord: &OrdHarness) -> usize {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    idx.ops()
        .iter()
        .filter(|op| op.op_type == op_type::SAVE)
        .count()
}

#[test]
fn agent_checkpoints_clean_dirty_nonlinear_rollback_dry_run_and_to_start() {
    let ord = OrdHarness::shared("agent-checkpoint-flow");
    init_repo(&ord);

    // Pre-run human work saved to DAG.
    fs::write(ord.work().join("app.txt"), b"v0-human\n").unwrap();
    let save_out = ord.run_in_process(["save", "-m", "human base"]);
    assert_eq!(save_out.status.code(), Some(0));
    let saved_before = saved_revision_count(&ord);

    let run = [0xC1; 16];
    let (run_hex, key_text, _active) = start_active_agent_run(&ord, run, vec![b"**".to_vec()]);

    // 1. Clean-tree checkpoint appends 0 SNAPSHOT ops and references RUN_START.
    let ops_before_clean = read_ops(&ord).len();
    let cp_clean = run_agent(
        &ord,
        [
            "agent",
            "checkpoint",
            "clean-start",
            "-m",
            "initial clean",
            "--json",
        ],
        &run_hex,
        &key_text,
    );
    assert_eq!(
        cp_clean.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&cp_clean.stderr)
    );
    let cp_clean_json = String::from_utf8(cp_clean.stdout).unwrap();
    assert!(
        cp_clean_json.contains("\"snapshot_recorded\":false"),
        "{cp_clean_json}"
    );
    assert_eq!(read_ops(&ord).len(), ops_before_clean);
    assert_eq!(saved_revision_count(&ord), saved_before);

    // 2. Dirty checkpoint 1 appends 1 SNAPSHOT op and 0 SAVE ops.
    fs::write(ord.work().join("app.txt"), b"v1-step-one\n").unwrap();
    fs::write(ord.work().join("extra.txt"), b"added-in-step-one\n").unwrap();
    let cp1 = run_agent(
        &ord,
        [
            "agent",
            "checkpoint",
            "step-1",
            "-m",
            "first milestone",
            "--json",
        ],
        &run_hex,
        &key_text,
    );
    assert_eq!(
        cp1.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&cp1.stderr)
    );
    let cp1_json = String::from_utf8(cp1.stdout).unwrap();
    assert!(
        cp1_json.contains("\"snapshot_recorded\":true"),
        "{cp1_json}"
    );
    assert_eq!(read_ops(&ord).len(), ops_before_clean + 1);
    assert_eq!(saved_revision_count(&ord), saved_before);

    // Verify no secret leaked into `.ord/runs/<run_id>/checkpoints`.
    let cp_file = ord
        .work()
        .join(".ord/runs")
        .join(&run_hex)
        .join("checkpoints");
    let raw_cp = fs::read(&cp_file).unwrap();
    assert!(
        !raw_cp
            .windows(key_text.len())
            .any(|w| w == key_text.as_bytes()),
        "ORD_AGENT_KEY must never be written to checkpoints file"
    );

    // 3. Dirty checkpoint 2.
    fs::write(ord.work().join("app.txt"), b"v2-step-two\n").unwrap();
    let cp2 = run_agent(&ord, ["agent", "checkpoint", "step-2"], &run_hex, &key_text);
    assert_eq!(cp2.status.code(), Some(0));

    // 4. Risky edit after step-2.
    fs::write(ord.work().join("app.txt"), b"v3-broken\n").unwrap();

    // 5. Dry-run rollback previews diff without mutating disk or oplog.
    let oplog_before_dry = fs::read(ord.work().join(".ord/oplog")).unwrap();
    let dry = run_agent(
        &ord,
        ["agent", "rollback", "step-1", "--dry-run", "--json"],
        &run_hex,
        &key_text,
    );
    assert_eq!(
        dry.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_json = String::from_utf8(dry.stdout).unwrap();
    assert!(dry_json.contains("\"dry_run\":true"), "{dry_json}");
    assert!(dry_json.contains("\"checkpoint\":\"step-1\""), "{dry_json}");
    assert_eq!(
        fs::read(ord.work().join("app.txt")).unwrap(),
        b"v3-broken\n"
    );
    assert_eq!(
        fs::read(ord.work().join(".ord/oplog")).unwrap(),
        oplog_before_dry
    );

    // 6. Non-linear rollback: rollback to step-1, then forward to step-2!
    let rb1 = run_agent(
        &ord,
        ["agent", "rollback", "step-1", "--yes"],
        &run_hex,
        &key_text,
    );
    assert_eq!(
        rb1.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&rb1.stderr)
    );
    assert_eq!(
        fs::read(ord.work().join("app.txt")).unwrap(),
        b"v1-step-one\n"
    );
    assert_eq!(
        fs::read(ord.work().join("extra.txt")).unwrap(),
        b"added-in-step-one\n"
    );

    let rb2 = run_agent(
        &ord,
        ["agent", "rollback", "step-2", "--yes"],
        &run_hex,
        &key_text,
    );
    assert_eq!(
        rb2.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&rb2.stderr)
    );
    assert_eq!(
        fs::read(ord.work().join("app.txt")).unwrap(),
        b"v2-step-two\n"
    );

    // 7. Rollback --to-start restores exact RUN_START state (extra.txt removed, app.txt back to v0-human).
    let rb_start = run_agent(
        &ord,
        ["agent", "rollback", "--to-start", "--yes"],
        &run_hex,
        &key_text,
    );
    assert_eq!(
        rb_start.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&rb_start.stderr)
    );
    assert_eq!(fs::read(ord.work().join("app.txt")).unwrap(), b"v0-human\n");
    assert!(!ord.work().join("extra.txt").exists());
    assert_eq!(saved_revision_count(&ord), saved_before);

    // Move back to step-2 as the agent so the run has a non-empty net diff for `ord undo --run`.
    let rb_back = run_agent(
        &ord,
        ["agent", "rollback", "step-2", "--yes"],
        &run_hex,
        &key_text,
    );
    assert_eq!(rb_back.status.code(), Some(0));
    assert_eq!(
        fs::read(ord.work().join("app.txt")).unwrap(),
        b"v2-step-two\n"
    );

    // Verify oplog has OP_RESTORE entries.
    let ops = read_ops(&ord);
    assert!(
        ops.iter()
            .filter(|(t, _)| *t == op_type::OP_RESTORE)
            .count()
            >= 4,
        "expected OP_RESTORE records in oplog"
    );

    // 8. Supervisor inspects checkpoints via `ord agent checkpoint list --run` and `ord agent show`.
    let prefix = &run_hex[..8];
    let list_out = ord.run_in_process(["agent", "checkpoint", "list", "--run", prefix, "--json"]);
    assert_eq!(
        list_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&list_out.stderr)
    );
    let list_json = String::from_utf8(list_out.stdout).unwrap();
    for needle in ["\"clean-start\"", "\"step-1\"", "\"step-2\""] {
        assert!(list_json.contains(needle), "missing {needle}: {list_json}");
    }

    let show_text_out = ord.run_in_process(["agent", "show", prefix]);
    assert_eq!(show_text_out.status.code(), Some(0));
    let show_text = String::from_utf8(show_text_out.stdout).unwrap();
    assert!(show_text.contains("checkpoints (3):"), "{show_text}");
    assert!(show_text.contains("[checkpoint: step-1]"), "{show_text}");
    assert!(show_text.contains("[checkpoint: step-2]"), "{show_text}");

    let show_json_out = ord.run_in_process(["agent", "show", prefix, "--json"]);
    assert_eq!(show_json_out.status.code(), Some(0));
    let show_json = String::from_utf8(show_json_out.stdout).unwrap();
    assert!(show_json.contains("\"checkpoints\":["), "{show_json}");
    assert!(show_json.contains("\"name\":\"step-1\""), "{show_json}");

    // 9. `ord verify` passes and `ord undo --run <prefix> --yes` cleanly reverts the run.
    let verify_out = ord.run_in_process(["verify"]);
    assert_eq!(
        verify_out.status.code(),
        Some(0),
        "ord verify failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );

    let undo_run_out = ord.run_in_process(["undo", "--run", prefix, "--yes"]);
    assert_eq!(
        undo_run_out.status.code(),
        Some(0),
        "ord undo --run failed: {}",
        String::from_utf8_lossy(&undo_run_out.stderr)
    );
    assert_eq!(fs::read(ord.work().join("app.txt")).unwrap(), b"v0-human\n");
    assert!(!ord.work().join("extra.txt").exists());

    // 10. Supervisor can also roll back to a recorded checkpoint via `--run <prefix>` (device mode).
    let sup_rb = ord.run_in_process(["agent", "rollback", "step-1", "--run", prefix, "--yes"]);
    assert_eq!(
        sup_rb.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&sup_rb.stderr)
    );
    assert_eq!(
        fs::read(ord.work().join("app.txt")).unwrap(),
        b"v1-step-one\n"
    );
    assert_eq!(
        fs::read(ord.work().join("extra.txt")).unwrap(),
        b"added-in-step-one\n"
    );
}

#[test]
fn agent_undo_stops_at_run_start_and_rejects_pre_run_op_target() {
    let ord = OrdHarness::shared("agent-undo-boundary");
    init_repo(&ord);

    // Pre-run human edit saved.
    fs::write(ord.work().join("human.txt"), b"precious human work\n").unwrap();
    let save_out = ord.run_in_process(["save", "-m", "human commit"]);
    assert_eq!(save_out.status.code(), Some(0));

    let pre_run_op_id = {
        let ops = read_ops(&ord);
        ops.last().unwrap().1.clone()
    };
    let pre_run_prefix = pre_run_op_id
        .split(':')
        .nth(1)
        .unwrap()
        .chars()
        .take(12)
        .collect::<String>();

    let run = [0xC2; 16];
    let (run_hex, key_text, _active) = start_active_agent_run(&ord, run, vec![b"**".to_vec()]);

    // Agent makes an edit and checkpoints it (1 SNAPSHOT after RUN_START).
    fs::write(ord.work().join("human.txt"), b"agent modified\n").unwrap();
    let cp = run_agent(
        &ord,
        ["agent", "checkpoint", "after-edit"],
        &run_hex,
        &key_text,
    );
    assert_eq!(cp.status.code(), Some(0));

    // First `ord undo` inside agent run undoes the agent's snapshot -> restores human.txt.
    let undo1 = run_agent(&ord, ["undo"], &run_hex, &key_text);
    assert_eq!(
        undo1.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&undo1.stderr)
    );
    assert_eq!(
        fs::read(ord.work().join("human.txt")).unwrap(),
        b"precious human work\n"
    );

    // Second `ord undo` inside agent run stops at RUN_START and returns NothingToUndo!
    let undo2 = run_agent(&ord, ["undo", "--json"], &run_hex, &key_text);
    assert_eq!(undo2.status.code(), Some(1));
    let undo2_err = String::from_utf8(undo2.stderr).unwrap();
    assert!(
        undo2_err.contains("\"kind\":\"nothing_to_undo\""),
        "expected nothing_to_undo at RUN_START boundary, got: {undo2_err}"
    );
    assert_eq!(
        fs::read(ord.work().join("human.txt")).unwrap(),
        b"precious human work\n"
    );

    // `ord undo --op <pre_run_op>` inside agent run fails closed with agent_run_boundary!
    let undo_pre = run_agent(
        &ord,
        ["undo", "--op", &pre_run_prefix, "--yes", "--json"],
        &run_hex,
        &key_text,
    );
    assert_eq!(undo_pre.status.code(), Some(1));
    let undo_pre_err = String::from_utf8(undo_pre.stderr).unwrap();
    assert!(
        undo_pre_err.contains("\"kind\":\"agent_run_boundary\""),
        "expected agent_run_boundary, got: {undo_pre_err}"
    );
    assert_eq!(
        fs::read(ord.work().join("human.txt")).unwrap(),
        b"precious human work\n"
    );
}

#[test]
fn agent_checkpoint_enforces_delegation_scope_and_tolerates_corrupt_index() {
    let ord = OrdHarness::shared("agent-checkpoint-scope-corrupt");
    init_repo(&ord);

    fs::create_dir_all(ord.work().join("src")).unwrap();
    fs::create_dir_all(ord.work().join("secrets")).unwrap();
    fs::write(ord.work().join("src/lib.rs"), b"pub fn ok() {}\n").unwrap();
    fs::write(ord.work().join("secrets/key.txt"), b"original\n").unwrap();
    let save_out = ord.run_in_process(["save", "-m", "initial"]);
    assert_eq!(save_out.status.code(), Some(0));

    let run = [0xC3; 16];
    let (run_hex, key_text, _active) = start_active_agent_run(&ord, run, vec![b"src/**".to_vec()]);

    // Out-of-scope edit rejected by `ord agent checkpoint`.
    fs::write(ord.work().join("secrets/key.txt"), b"tampered\n").unwrap();
    let bad_cp = run_agent(
        &ord,
        ["agent", "checkpoint", "bad", "--json"],
        &run_hex,
        &key_text,
    );
    assert_eq!(bad_cp.status.code(), Some(1));
    let bad_err = String::from_utf8(bad_cp.stderr).unwrap();
    assert!(
        bad_err.contains("\"kind\":\"agent_scope_violation\""),
        "expected agent_scope_violation, got: {bad_err}"
    );

    // Out-of-scope rollback also enforces delegation scope.
    let bad_rb = run_agent(
        &ord,
        ["agent", "rollback", "--to-start", "--yes", "--json"],
        &run_hex,
        &key_text,
    );
    assert_eq!(bad_rb.status.code(), Some(1));
    let bad_rb_err = String::from_utf8(bad_rb.stderr).unwrap();
    assert!(
        bad_rb_err.contains("\"kind\":\"agent_scope_violation\""),
        "expected agent_scope_violation on rollback, got: {bad_rb_err}"
    );

    // Corrupt local checkpoints file must never break `agent list`, `agent show`, `checkpoint list`, or `verify`.
    let cp_file = ord
        .work()
        .join(".ord/runs")
        .join(&run_hex)
        .join("checkpoints");
    fs::write(&cp_file, b"corrupt-garbage-bytes").unwrap();

    let prefix = &run_hex[..8];
    assert_eq!(ord.run_in_process(["agent", "list"]).status.code(), Some(0));
    assert_eq!(
        ord.run_in_process(["agent", "show", prefix]).status.code(),
        Some(0)
    );
    assert_eq!(
        ord.run_in_process(["agent", "checkpoint", "list", "--run", prefix])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(ord.run_in_process(["verify"]).status.code(), Some(0));
}

#[test]
fn agent_rollback_rejects_invalid_targets_without_snapshotting_dirty_wc() {
    let ord = OrdHarness::shared("agent-rollback-invalid-no-snap");
    init_repo(&ord);

    fs::write(ord.work().join("file.txt"), b"base\n").unwrap();
    let save_out = ord.run_in_process(["save", "-m", "base"]);
    assert_eq!(save_out.status.code(), Some(0));

    let run1 = [0xD1; 16];
    let (run1_hex, _key1, _active1) = start_active_agent_run(&ord, run1, vec![b"**".to_vec()]);
    let run1_prefix = &run1_hex[..8];

    let run2 = [0xD2; 16];
    let (run2_hex, key2, _active2) = start_active_agent_run(&ord, run2, vec![b"**".to_vec()]);

    // Dirty the working copy so any premature snapshot would append a SNAPSHOT op to `.ord/oplog`.
    fs::write(ord.work().join("file.txt"), b"dirty uncommitted edit\n").unwrap();
    let ops_before = read_ops(&ord);
    let oplog_before = fs::read(ord.work().join(".ord/oplog")).unwrap();

    // 1. Unknown checkpoint name (supervisor mode with --run).
    let bad_cp = ord.run_in_process(["agent", "rollback", "nonexistent-cp", "--run", run1_prefix]);
    assert_ne!(bad_cp.status.code(), Some(0));
    assert_eq!(
        read_ops(&ord),
        ops_before,
        "unknown checkpoint must not append any op to .ord/oplog"
    );
    assert_eq!(
        fs::read(ord.work().join(".ord/oplog")).unwrap(),
        oplog_before
    );

    // 2. Missing `--run` outside an agent run.
    let missing_run = ord.run_in_process(["agent", "rollback", "--to-start"]);
    assert_ne!(missing_run.status.code(), Some(0));
    assert_eq!(
        read_ops(&ord),
        ops_before,
        "missing --run must not append any op to .ord/oplog"
    );
    assert_eq!(
        fs::read(ord.work().join(".ord/oplog")).unwrap(),
        oplog_before
    );

    // 3. Cross-run target inside an active agent run.
    let cross_run = run_agent(
        &ord,
        ["agent", "rollback", "--to-start", "--run", run1_prefix],
        &run2_hex,
        &key2,
    );
    assert_ne!(cross_run.status.code(), Some(0));
    assert_eq!(
        read_ops(&ord),
        ops_before,
        "cross-run target must not append any op to .ord/oplog"
    );
    assert_eq!(
        fs::read(ord.work().join(".ord/oplog")).unwrap(),
        oplog_before
    );
}

#[test]
fn agent_rollback_refuses_active_bisect_matching_dry_run() {
    let ord = OrdHarness::shared("agent-rollback-bisect-guard");
    init_repo(&ord);

    fs::write(ord.work().join("file.txt"), b"v1\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "v1"]).status.code(),
        Some(0)
    );
    fs::write(ord.work().join("file.txt"), b"v2\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "v2"]).status.code(),
        Some(0)
    );

    let run = [0xD3; 16];
    let (run_hex, _key, _active) = start_active_agent_run(&ord, run, vec![b"**".to_vec()]);
    let prefix = &run_hex[..8];

    // Start an active bisect session.
    let bisect_start = ord.run_in_process(["bisect", "start", "--bad", "@-", "--good", "@--"]);
    assert_eq!(
        bisect_start.status.code(),
        Some(0),
        "bisect start failed: {}",
        String::from_utf8_lossy(&bisect_start.stderr)
    );

    let ops_before = read_ops(&ord);
    let dry = ord.run_in_process([
        "agent",
        "rollback",
        "--to-start",
        "--run",
        prefix,
        "--dry-run",
    ]);
    let real = ord.run_in_process(["agent", "rollback", "--to-start", "--run", prefix]);

    assert_ne!(dry.status.code(), Some(0));
    assert_ne!(real.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&real.stderr),
        String::from_utf8_lossy(&dry.stderr),
        "agent rollback must fail with the same bisect refusal error as --dry-run"
    );
    assert_eq!(
        read_ops(&ord),
        ops_before,
        "bisect refusal must not append any op to .ord/oplog"
    );
}

#[test]
fn agent_checkpoint_show_and_diff_cover_single_pair_dirty_wc_paths_json_and_errors() {
    let ord = OrdHarness::shared("agent-checkpoint-show-diff");
    init_repo(&ord);
    fs::write(ord.work().join("a.txt"), b"a0\n").unwrap();
    fs::write(ord.work().join("b.txt"), b"b0\n").unwrap();
    let ok = |out: Output| -> String {
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    ok(ord.run_in_process(["save", "-m", "base"]));

    let (run1_hex, key1, _active1) = start_active_agent_run(&ord, [0xE1; 16], vec![b"**".to_vec()]);
    let prefix1 = &run1_hex[..8];

    // Reserved subcommand names are rejected even with `--`.
    for reserved in ["list", "show", "diff"] {
        let bad = run_agent(
            &ord,
            ["agent", "checkpoint", "--", reserved],
            &run1_hex,
            &key1,
        );
        assert_ne!(
            bad.status.code(),
            Some(0),
            "reserved '{reserved}' must fail"
        );
    }

    // cp0 (clean at run start), cp1 (a.txt + c.txt), cp1-same (identical), cp2 (b.txt).
    ok(run_agent(
        &ord,
        ["agent", "checkpoint", "cp0"],
        &run1_hex,
        &key1,
    ));
    fs::write(ord.work().join("a.txt"), b"a1\n").unwrap();
    fs::write(ord.work().join("c.txt"), b"c1\n").unwrap();
    ok(run_agent(
        &ord,
        ["agent", "checkpoint", "cp1", "-m", "first edit"],
        &run1_hex,
        &key1,
    ));
    ok(run_agent(
        &ord,
        ["agent", "checkpoint", "cp1-same"],
        &run1_hex,
        &key1,
    ));
    fs::write(ord.work().join("b.txt"), b"b2\n").unwrap();
    ok(run_agent(
        &ord,
        ["agent", "checkpoint", "cp2"],
        &run1_hex,
        &key1,
    ));

    // 1. `checkpoint show` for cp1 (--json, --stat, --patch) diffs against prior checkpoint cp0.
    let show1 = ok(ord.run_in_process([
        "agent",
        "checkpoint",
        "show",
        "cp1",
        "--run",
        prefix1,
        "--stat",
        "--patch",
        "--json",
    ]));
    for needle in [
        "\"name\":\"cp1\"",
        "\"previous_checkpoint\":\"cp0\"",
        "\"path\":\"a.txt\"",
        "\"path\":\"c.txt\"",
        "+a1",
    ] {
        assert!(show1.contains(needle), "missing {needle}: {show1}");
    }
    let show0 = ok(ord.run_in_process(["agent", "checkpoint", "show", "cp0", "--run", prefix1]));
    assert!(
        show0.contains("cp0") && show0.contains("run start"),
        "{show0}"
    );

    // 2. Checkpoint-to-checkpoint diff with path filter and identical-tree empty diff.
    let diff_pair = ok(ord.run_in_process([
        "agent",
        "checkpoint",
        "diff",
        "cp0",
        "cp2",
        "--run",
        prefix1,
        "--json",
        "--",
        "b.txt",
    ]));
    assert!(
        diff_pair.contains("\"to\":\"cp2\"") && diff_pair.contains("\"to_kind\":\"checkpoint\""),
        "{diff_pair}"
    );
    assert!(
        diff_pair.contains("\"path\":\"b.txt\"") && !diff_pair.contains("\"path\":\"a.txt\""),
        "{diff_pair}"
    );

    let diff_same = ok(ord.run_in_process([
        "agent",
        "checkpoint",
        "diff",
        "cp1",
        "cp1-same",
        "--run",
        prefix1,
        "--stat",
        "--json",
    ]));
    assert!(diff_same.contains("\"files\":[]"), "{diff_same}");

    // 3. Active dirty working-copy diff (omitted <to>) is strictly read-only.
    fs::write(ord.work().join("a.txt"), b"a-dirty\n").unwrap();
    let ops_before = read_ops(&ord);
    let oplog_before = fs::read(ord.work().join(".ord/oplog")).unwrap();
    let diff_dirty = ok(run_agent(
        &ord,
        ["agent", "checkpoint", "diff", "cp2", "--json"],
        &run1_hex,
        &key1,
    ));
    assert!(
        diff_dirty.contains("\"to_kind\":\"working_copy\"") && diff_dirty.contains("+a-dirty"),
        "{diff_dirty}"
    );
    assert_eq!(read_ops(&ord), ops_before, "diff must not append ops");
    assert_eq!(
        fs::read(ord.work().join(".ord/oplog")).unwrap(),
        oplog_before,
        "diff must not mutate .ord/oplog"
    );

    // 4. Error cases: unknown checkpoint and cross-run checkpoint lookup.
    assert_ne!(
        ord.run_in_process(["agent", "checkpoint", "show", "missing", "--run", prefix1])
            .status
            .code(),
        Some(0)
    );
    let (run2_hex, _key2, _active2) =
        start_active_agent_run(&ord, [0xE2; 16], vec![b"**".to_vec()]);
    assert_ne!(
        ord.run_in_process([
            "agent",
            "checkpoint",
            "show",
            "cp1",
            "--run",
            &run2_hex[..8]
        ])
        .status
        .code(),
        Some(0)
    );
}
