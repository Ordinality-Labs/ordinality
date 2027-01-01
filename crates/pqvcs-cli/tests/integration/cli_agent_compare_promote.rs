//! Integration tests for `ord agent compare` and `ord agent promote`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::path::Path;
use std::process::Output;

use pqvcs_cli::keys::{publish_delegation, Signer};
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::KeyPair;
use pqvcs_kernel::record::{op_type, ActionType, DelegationRecord, DelegationScope, SignedRecord};

use pqvcs_cli_test_support::{current_view, init_repo, with_write_repo, OrdHarness};

fn run_agent_in_dir<I, S>(
    ord: &OrdHarness,
    dir: &Path,
    args: I,
    run_hex: &str,
    key_text: &str,
) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let env = [
        ("ORD_AGENT_RUN", Some(OsStr::new(run_hex))),
        ("ORD_AGENT_KEY", Some(OsStr::new(key_text))),
    ];
    ord.run_in_process_with_env(dir, args, &env)
}

/// Starts an active agent run in `work_dir` and returns `(run_hex, key_text, active_lock, agent_signer)`.
fn start_active_agent_run_in(
    ord: &OrdHarness,
    work_dir: &Path,
    run: [u8; 16],
    workload: &[u8],
) -> (String, String, File, Signer) {
    let run_hex = hex::encode(run);

    let repo = Repo::open(work_dir, LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = pqvcs_keystore::KeyStore::file(ord.key_dir());
    let verified = pqvcs_cli::keys::ensure_key_store_outside_repo(repo.root(), &key_store).unwrap();
    let mut stderr = std::io::sink();
    let device = pqvcs_cli::keys::device_signer_verified(&repo, &verified, &mut stderr).unwrap();
    let Signer::Device(device_key) = &device else {
        panic!("expected device signer");
    };
    let profile = repo.config().profile;
    let (agent_key, secret) = KeyPair::generate_exportable(profile).unwrap();
    let secret_text = secret.to_text().unwrap().as_str().to_owned();
    let now = SystemClock.now();
    let delegation = DelegationRecord {
        delegator: device_key.key_id(),
        agent_public_key: agent_key.public().clone(),
        workload: workload.to_vec(),
        agent_run: run.to_vec(),
        scopes: vec![DelegationScope {
            repository: repo.config().repository.to_vec(),
            patterns: vec![b"**".to_vec()],
            actions: vec![ActionType::Land],
        }],
        not_before: now.saturating_sub(1_000),
        expiry: now.saturating_add(3_600_000),
    };
    let signed = SignedRecord::sign(&delegation, device_key, profile).unwrap();
    publish_delegation(&repo, &run, &signed, device_key.public()).unwrap();
    let agent = Signer::Agent {
        key: agent_key,
        delegation_id: signed.entry_id(repo.config().hash),
        delegation: signed,
        run,
    };
    let view = current_view(&repo, &idx);
    record(
        &repo,
        &mut idx,
        &agent,
        op_type::RUN_START,
        &view,
        &[],
        None,
    )
    .unwrap();
    drop(idx);
    drop(repo);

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
    (run_hex, secret_text, active, agent)
}

/// Snapshots `work_dir` under `agent`, records `RUN_END`, and releases `active`.
fn finish_agent_run_in(work_dir: &Path, agent: Signer, active: File) {
    let repo = Repo::open(work_dir, LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    pqvcs_cli::wc::scan::snapshot(&repo, &mut idx, &agent).unwrap();
    let view = current_view(&repo, &idx);
    record(&repo, &mut idx, &agent, op_type::RUN_END, &view, &[], None).unwrap();
    drop(idx);
    drop(repo);
    drop(active);
}

fn read_ops(ord: &OrdHarness) -> Vec<(u64, String)> {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    idx.ops()
        .iter()
        .map(|op| (op.op_type, op.op_id.render()))
        .collect()
}

fn ord_dir_snapshot(ord: &OrdHarness) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    let root = ord.work().join(".ord");
    let mut stack = vec![root.clone()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let meta = entry.metadata().unwrap();
            if meta.is_dir() {
                stack.push(path);
            } else {
                let rel = path
                    .strip_prefix(&root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                out.push((rel, meta.len()));
            }
        }
    }
    out.sort();
    out
}

#[test]
fn compare_two_runs_side_by_side_overlap_stat_patch_json_and_read_only() {
    let ord = OrdHarness::shared("agent-compare-basic");
    init_repo(&ord);

    fs::write(ord.work().join("shared.txt"), b"base line\n").unwrap();
    let save_out = ord.run_in_process(["save", "-m", "base"]);
    assert_eq!(save_out.status.code(), Some(0));

    // Run A: modifies shared.txt, adds only_a.txt, records a checkpoint.
    let (run_a, key_a, lock_a, signer_a) =
        start_active_agent_run_in(&ord, &ord.work(), [0xA1; 16], b"local:agent-a");
    fs::write(ord.work().join("shared.txt"), b"from-a\n").unwrap();
    fs::write(ord.work().join("only_a.txt"), b"alpha\n").unwrap();
    let cp_out = run_agent_in_dir(
        &ord,
        &ord.work(),
        ["agent", "checkpoint", "mid-a", "-m", "checkpoint a"],
        &run_a,
        &key_a,
    );
    assert_eq!(cp_out.status.code(), Some(0));
    finish_agent_run_in(&ord.work(), signer_a, lock_a);

    // Reset working copy back to base so Run B starts from the same base tree.
    let restore_out = ord.run_in_process(["restore", "--from", "@-"]);
    assert_eq!(restore_out.status.code(), Some(0));
    let _ = fs::remove_file(ord.work().join("only_a.txt"));

    // Run B: modifies shared.txt differently, adds only_b.txt.
    let (run_b, _key_b, lock_b, signer_b) =
        start_active_agent_run_in(&ord, &ord.work(), [0xB2; 16], b"local:agent-b");
    fs::write(ord.work().join("shared.txt"), b"from-b\n").unwrap();
    fs::write(ord.work().join("only_b.txt"), b"beta\n").unwrap();
    finish_agent_run_in(&ord.work(), signer_b, lock_b);

    let ord_before = ord_dir_snapshot(&ord);
    let ops_before = read_ops(&ord);

    // 1. Plain side-by-side comparison.
    let cmp_out = ord.run_in_process(["agent", "compare", &run_a[..8], &run_b[..8]]);
    assert_eq!(
        cmp_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&cmp_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&cmp_out.stdout);
    assert!(stdout.contains("RUN"), "missing table header: {stdout}");
    assert!(stdout.contains("STATUS"), "missing STATUS column: {stdout}");
    assert!(stdout.contains("CKPTS"), "missing CKPTS column: {stdout}");
    assert!(
        stdout.contains("DIFFSTAT"),
        "missing DIFFSTAT column: {stdout}"
    );
    assert!(
        stdout.contains("base alignment: aligned"),
        "expected aligned base: {stdout}"
    );
    assert!(
        stdout.contains("shared.txt"),
        "missing shared path: {stdout}"
    );
    assert!(
        stdout.contains("only_a.txt"),
        "missing unique path A: {stdout}"
    );
    assert!(
        stdout.contains("only_b.txt"),
        "missing unique path B: {stdout}"
    );

    // 2. --stat --patch --path shared.txt shows unified diff only for shared.txt.
    let patch_out = ord.run_in_process([
        "agent",
        "compare",
        &run_a[..8],
        &run_b[..8],
        "--stat",
        "--patch",
        "--path",
        "shared.txt",
    ]);
    assert_eq!(
        patch_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&patch_out.stderr)
    );
    let patch_stdout = String::from_utf8_lossy(&patch_out.stdout);
    assert!(
        patch_stdout.contains("-from-a") && patch_stdout.contains("+from-b"),
        "expected unified diff between run A and run B: {patch_stdout}"
    );
    assert!(
        !patch_stdout.contains("only_a.txt"),
        "path filter should exclude only_a.txt: {patch_stdout}"
    );

    // 3. --json emits deterministic ordinality.cli.v1 JSON across repeated runs.
    let json1 = ord.run_in_process(["agent", "compare", &run_a[..8], &run_b[..8], "--json"]);
    let json2 = ord.run_in_process(["agent", "compare", &run_a[..8], &run_b[..8], "--json"]);
    assert_eq!(json1.status.code(), Some(0));
    assert_eq!(json2.status.code(), Some(0));
    assert_eq!(
        json1.stdout, json2.stdout,
        "compare --json output must be byte-for-byte deterministic"
    );
    let json_text = String::from_utf8_lossy(&json1.stdout);
    assert!(json_text.contains(r#""schema":"ordinality.cli.v1""#));
    assert!(json_text.contains(r#""command":"agent compare""#));
    assert!(json_text.contains(r#""ok":true"#));
    assert!(json_text.contains(r#""checkpoint_count":1"#));
    assert!(json_text.contains(r#""aligned":true"#));
    assert!(json_text.contains(r#""shared_paths""#));
    assert!(json_text.contains(r#""unique_paths""#));

    // Strictly read-only: .ord/ and oplog must be unchanged.
    assert_eq!(ord_dir_snapshot(&ord), ord_before);
    assert_eq!(read_ops(&ord), ops_before);
}

#[test]
fn compare_secondary_workspace_runs_diverged_bases_and_promote_winner() {
    let ord = OrdHarness::shared("agent-compare-ws");
    init_repo(&ord);

    fs::write(ord.work().join("lib.rs"), b"pub fn v() -> u32 { 1 }\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "v1"]).status.code(),
        Some(0)
    );

    // Create secondary workspace ws-b based on v1.
    let ws_b_dir = ord.work().parent().unwrap().join("ws-b");
    let add_ws = ord.run_in_process([
        "workspace",
        "add",
        ws_b_dir.to_str().unwrap(),
        "--name",
        "ws-b",
    ]);
    assert_eq!(
        add_ws.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&add_ws.stderr)
    );

    // Advance default workspace base so run A and run B have diverged base trees.
    fs::write(ord.work().join("extra.txt"), b"extra-base\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "v2-default"])
            .status
            .code(),
        Some(0)
    );

    // Run A in default workspace.
    let (run_a, _key_a, lock_a, signer_a) =
        start_active_agent_run_in(&ord, &ord.work(), [0xC1; 16], b"local:ws-default");
    fs::write(ord.work().join("lib.rs"), b"pub fn v() -> u32 { 2 }\n").unwrap();
    finish_agent_run_in(&ord.work(), signer_a, lock_a);

    // Run B in secondary workspace ws-b.
    let (run_b, _key_b, lock_b, signer_b) =
        start_active_agent_run_in(&ord, &ws_b_dir, [0xC2; 16], b"local:ws-secondary");
    fs::write(ws_b_dir.join("lib.rs"), b"pub fn v() -> u32 { 42 }\n").unwrap();
    finish_agent_run_in(&ws_b_dir, signer_b, lock_b);

    // Compare run A and run B with --patch.
    let cmp_out = ord.run_in_process(["agent", "compare", &run_a[..8], &run_b[..8], "--patch"]);
    assert_eq!(
        cmp_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&cmp_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&cmp_out.stdout);
    assert!(
        stdout.contains("ws-b"),
        "expected secondary workspace name in output: {stdout}"
    );
    assert!(
        stdout.contains("diverged"),
        "expected diverged base alignment notice: {stdout}"
    );
    assert!(
        stdout.contains("pub fn v() -> u32 { 42 }"),
        "expected diff to resolve ws-b's output tree: {stdout}"
    );

    // Promote run B (from ws-b) into default workspace with --force (discarding
    // run A's conflicting lib.rs edit), --save -m, and --discard run A.
    let prom_out = ord.run_in_process([
        "agent",
        "promote",
        &run_b[..8],
        "--force",
        "--save",
        "-m",
        "Adopt ws-b winner",
        "--discard",
        &run_a[..8],
    ]);
    assert_eq!(
        prom_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&prom_out.stderr)
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("lib.rs")).unwrap(),
        "pub fn v() -> u32 { 42 }\n"
    );
    // Secondary workspace must remain intact (R13).
    assert!(ws_b_dir.exists(), "secondary workspace must not be deleted");

    // Verify repository integrity offline.
    let verify_out = ord.run_in_process(["verify"]);
    assert_eq!(
        verify_out.status.code(),
        Some(0),
        "ord verify failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
}

#[test]
fn promote_dry_run_save_discard_and_oplog_preservation() {
    let ord = OrdHarness::shared("agent-promote-flow");
    init_repo(&ord);

    fs::write(ord.work().join("app.txt"), b"initial\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "initial"]).status.code(),
        Some(0)
    );

    // Run A (winner).
    let (run_a, _key_a, lock_a, signer_a) =
        start_active_agent_run_in(&ord, &ord.work(), [0xD1; 16], b"local:winner");
    fs::write(ord.work().join("app.txt"), b"winning fix\n").unwrap();
    finish_agent_run_in(&ord.work(), signer_a, lock_a);

    // Run B (loser) overwrites app.txt in working copy.
    let (run_b, _key_b, lock_b, signer_b) =
        start_active_agent_run_in(&ord, &ord.work(), [0xD2; 16], b"local:loser");
    fs::write(ord.work().join("app.txt"), b"losing attempt\n").unwrap();
    finish_agent_run_in(&ord.work(), signer_b, lock_b);

    let ord_before = ord_dir_snapshot(&ord);
    let ops_before = read_ops(&ord);

    // 1. Dry-run preview (human + JSON) with --force leaves .ord/ and working copy untouched.
    let dry_human = ord.run_in_process([
        "agent",
        "promote",
        &run_a[..8],
        "--force",
        "--dry-run",
        "--save",
        "-m",
        "Winner",
        "--discard",
        &run_b[..8],
    ]);
    assert_eq!(dry_human.status.code(), Some(0));
    let dry_text = String::from_utf8_lossy(&dry_human.stdout);
    assert!(dry_text.contains("would promote agent run"));
    assert!(dry_text.contains("would record Device-signed SAVE revision"));
    assert!(dry_text.contains("would mark 1 run(s) discarded"));

    let dry_json = ord.run_in_process([
        "agent",
        "promote",
        &run_a[..8],
        "--force",
        "--dry-run",
        "--save",
        "-m",
        "Winner",
        "--discard",
        &run_b[..8],
        "--json",
    ]);
    assert_eq!(dry_json.status.code(), Some(0));
    let dry_json_text = String::from_utf8_lossy(&dry_json.stdout);
    assert!(dry_json_text.contains(r#""schema":"ordinality.cli.v1""#));
    assert!(dry_json_text.contains(r#""command":"agent promote""#));
    assert!(dry_json_text.contains(r#""dry_run":true"#));
    assert!(dry_json_text.contains(&run_b));

    assert_eq!(ord_dir_snapshot(&ord), ord_before);
    assert_eq!(read_ops(&ord), ops_before);
    assert_eq!(
        fs::read_to_string(ord.work().join("app.txt")).unwrap(),
        "losing attempt\n"
    );

    // 2. Real promote with --force --save -m "Winner" --discard <run_b> --json.
    let prom = ord.run_in_process([
        "agent",
        "promote",
        &run_a[..8],
        "--force",
        "--save",
        "-m",
        "Winner",
        "--discard",
        &run_b[..8],
        "--json",
    ]);
    assert_eq!(
        prom.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&prom.stderr)
    );
    let prom_json = String::from_utf8_lossy(&prom.stdout);
    assert!(prom_json.contains(r#""dry_run":false"#));
    assert!(prom_json.contains(r#""save_op_id":"#));
    assert!(prom_json.contains(&run_b));

    assert_eq!(
        fs::read_to_string(ord.work().join("app.txt")).unwrap(),
        "winning fix\n"
    );

    // Oplog contains OP_RESTORE and SAVE, and all prior ops remain intact.
    let ops_after = read_ops(&ord);
    assert!(ops_after.len() >= ops_before.len() + 2);
    assert!(ops_after.iter().any(|(t, _)| *t == op_type::OP_RESTORE));
    assert!(
        ops_after
            .iter()
            .filter(|(t, _)| *t == op_type::SAVE)
            .count()
            >= 2
    );
    assert_eq!(&ops_after[..ops_before.len()], ops_before.as_slice());

    // Discarded marker is reflected in compare --json without mutating oplog.
    let cmp_after = ord.run_in_process(["agent", "compare", &run_a[..8], &run_b[..8], "--json"]);
    assert_eq!(cmp_after.status.code(), Some(0));
    let cmp_json = String::from_utf8_lossy(&cmp_after.stdout);
    assert!(cmp_json.contains(r#""discarded":true"#));
    assert!(cmp_json.contains(r#""discarded":false"#));

    let verify_out = ord.run_in_process(["verify"]);
    assert_eq!(verify_out.status.code(), Some(0));
}

#[test]
fn promote_refuses_active_dead_inside_agent_run_and_bisect() {
    let ord = OrdHarness::shared("agent-promote-guards");
    init_repo(&ord);

    fs::write(ord.work().join("file.txt"), b"v0\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "v0"]).status.code(),
        Some(0)
    );

    // Finished run for inside-agent-run and bisect guard checks.
    let (finished_run, _k0, lock0, signer0) =
        start_active_agent_run_in(&ord, &ord.work(), [0xE0; 16], b"local:done");
    fs::write(ord.work().join("file.txt"), b"v1\n").unwrap();
    finish_agent_run_in(&ord.work(), signer0, lock0);

    // Active run (lock still held).
    let (active_run, active_key, active_lock, _active_signer) =
        start_active_agent_run_in(&ord, &ord.work(), [0xE1; 16], b"local:active");

    let active_err = ord.run_in_process(["agent", "promote", &active_run[..8]]);
    assert_ne!(active_err.status.code(), Some(0));
    let active_stderr = String::from_utf8_lossy(&active_err.stderr);
    assert!(
        active_stderr.contains("still active") && active_stderr.contains("left unchanged"),
        "expected clear active-run error: {active_stderr}"
    );

    // Inside an active agent run -> refused.
    let nested_err = run_agent_in_dir(
        &ord,
        &ord.work(),
        ["agent", "promote", &finished_run[..8]],
        &active_run,
        &active_key,
    );
    assert_ne!(nested_err.status.code(), Some(0));
    let nested_stderr = String::from_utf8_lossy(&nested_err.stderr);
    assert!(
        nested_stderr.contains("outside an agent run"),
        "expected agent-run refusal: {nested_stderr}"
    );

    // Drop lock without recording RUN_END -> run is now Dead.
    drop(active_lock);
    let dead_err = ord.run_in_process(["agent", "promote", &active_run[..8]]);
    assert_ne!(dead_err.status.code(), Some(0));
    let dead_stderr = String::from_utf8_lossy(&dead_err.stderr);
    assert!(
        dead_stderr.contains("died")
            && dead_stderr.contains("left unchanged")
            && dead_stderr.contains("ord agent close"),
        "expected clear dead-run error with close guidance: {dead_stderr}"
    );

    // Active bisect -> refused.
    with_write_repo(&ord, |repo, idx, _device| {
        let _ = (repo, idx);
    });
    fs::write(ord.work().join("file.txt"), b"v2\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "v2"]).status.code(),
        Some(0)
    );
    let bisect_start = ord.run_in_process(["bisect", "start", "--bad", "@-", "--good", "@--"]);
    assert_eq!(
        bisect_start.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&bisect_start.stderr)
    );
    let bisect_err = ord.run_in_process(["agent", "promote", &finished_run[..8]]);
    assert_ne!(bisect_err.status.code(), Some(0));
    let bisect_stderr = String::from_utf8_lossy(&bisect_err.stderr);
    assert!(
        bisect_stderr.contains("bisect"),
        "expected bisect refusal: {bisect_stderr}"
    );
}

#[test]
fn promote_save_without_message_fails_fast_before_restore_under_non_interactive_and_json() {
    let ord = OrdHarness::shared("agent-promote-save-non-interactive");
    init_repo(&ord);

    fs::write(ord.work().join("file.txt"), b"v0\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "v0"]).status.code(),
        Some(0)
    );

    // Record a finished agent run that edits file.txt to "v1\n", then restore
    // the working copy back to "v0\n" so promoting would mutate file.txt.
    let (finished_run, _k0, lock0, signer0) =
        start_active_agent_run_in(&ord, &ord.work(), [0xE2; 16], b"local:done");
    fs::write(ord.work().join("file.txt"), b"v1\n").unwrap();
    finish_agent_run_in(&ord.work(), signer0, lock0);
    assert_eq!(
        ord.run_in_process(["restore", "file.txt"]).status.code(),
        Some(0)
    );
    assert_eq!(fs::read(ord.work().join("file.txt")).unwrap(), b"v0\n");

    let ops_before = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        idx.ops().len()
    };

    // Configure an explicit sentinel editor so we prove non-interactive and
    // --json refuse even when $EDITOR is set, and never spawn the editor.
    let marker = ord.work().parent().unwrap().join("promote-editor-invoked");
    let _ = fs::remove_file(&marker);
    #[cfg(unix)]
    let sentinel_editor = {
        use std::os::unix::fs::PermissionsExt;
        let script = ord.work().parent().unwrap().join("promote-sentinel.sh");
        fs::write(
            &script,
            format!("#!/bin/sh\ntouch '{}'\nexit 99\n", marker.display()),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        script.into_os_string()
    };
    #[cfg(not(unix))]
    let sentinel_editor = std::ffi::OsString::from("ord-sentinel-editor-must-not-run");

    // 1. `--non-interactive` with `--save` and no `-m`.
    let out = ord.run_in_process_with_env(
        &ord.work(),
        [
            "--non-interactive",
            "agent",
            "promote",
            &finished_run[..8],
            "--save",
        ],
        &[
            ("VISUAL", None),
            ("EDITOR", Some(sentinel_editor.as_os_str())),
            ("ORD_NON_INTERACTIVE", None),
        ],
    );
    assert_ne!(out.status.code(), Some(0));
    let stderr_text = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr_text.contains("-m <MESSAGE>"),
        "expected -m guidance, got: {stderr_text}"
    );
    assert!(
        !marker.exists(),
        "promote --save --non-interactive spawned $EDITOR"
    );

    // 2. `ORD_NON_INTERACTIVE=1` with `--save` and no `-m`.
    let out = ord.run_in_process_with_env(
        &ord.work(),
        ["agent", "promote", &finished_run[..8], "--save"],
        &[
            ("VISUAL", None),
            ("EDITOR", Some(sentinel_editor.as_os_str())),
            ("ORD_NON_INTERACTIVE", Some(OsStr::new("1"))),
        ],
    );
    assert_ne!(out.status.code(), Some(0));
    let stderr_text = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr_text.contains("-m <MESSAGE>"),
        "expected -m guidance, got: {stderr_text}"
    );
    assert!(
        !marker.exists(),
        "promote --save ORD_NON_INTERACTIVE=1 spawned $EDITOR"
    );

    // 3. `--json` with `--save` and no `-m`.
    let out = ord.run_in_process_with_env(
        &ord.work(),
        ["agent", "promote", &finished_run[..8], "--save", "--json"],
        &[
            ("VISUAL", None),
            ("EDITOR", Some(sentinel_editor.as_os_str())),
            ("ORD_NON_INTERACTIVE", None),
        ],
    );
    assert_ne!(out.status.code(), Some(0));
    let json_text = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.stdout.is_empty()
            && json_text.contains("\"ok\":false")
            && json_text.contains("interactive_required")
            && json_text.contains("-m <MESSAGE>"),
        "expected structured interactive_required JSON error on stderr, got stdout={} stderr={json_text}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert!(!marker.exists(), "promote --save --json spawned $EDITOR");

    // Working copy and oplog must remain completely untouched (no OP_RESTORE).
    assert_eq!(fs::read(ord.work().join("file.txt")).unwrap(), b"v0\n");
    let ops_after = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        idx.ops().len()
    };
    assert_eq!(
        ops_after, ops_before,
        "promote --save must not commit OP_RESTORE before editor guard"
    );
}
