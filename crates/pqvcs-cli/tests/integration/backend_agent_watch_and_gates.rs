//! End-to-end integration tests for `ord agent watch`, `--on-scope-violation prompt`,
//! `agent.remote_actions` policy reporting, and remote-action approval gates on
//! `ord git push`, `ord pr create`, and `ord pr merge`.

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};
use pqvcs_kernel::record::op_type;

use crate::backend_agent::{indexed_ops, init_repository, ord_with_private_key_dir};

fn watch_child_command(ord: &OrdHarness, mode: &str, extra_args: &[&str]) -> Command {
    let test_exe = std::env::current_exe().unwrap();
    let mut cmd = ord.command(["agent"]);
    cmd.args(extra_args);
    cmd.args([
        "--",
        test_exe.to_str().unwrap(),
        "--exact",
        "backend_agent_watch_and_gates::watch_child_helper",
        "--ignored",
        "--nocapture",
        "--test-threads=1",
    ])
    .env("ORD_WATCH_TEST_MODE", mode)
    .env("ORD_WATCH_TEST_WORK", ord.work());
    cmd
}

#[test]
#[ignore]
fn watch_child_helper() {
    let Ok(mode) = std::env::var("ORD_WATCH_TEST_MODE") else {
        return;
    };
    let work = PathBuf::from(std::env::var("ORD_WATCH_TEST_WORK").unwrap());
    match mode.as_str() {
        "edit-then-wait" => {
            let ready = PathBuf::from(std::env::var("ORD_WATCH_READY_FILE").unwrap());
            let stop = PathBuf::from(std::env::var("ORD_WATCH_STOP_FILE").unwrap());
            fs::write(work.join("allowed/ok.txt"), b"live allowed edit\n").unwrap();
            fs::write(work.join("denied.txt"), b"live denied edit\n").unwrap();
            fs::write(&ready, b"ready").unwrap();
            let deadline = Instant::now() + Duration::from_secs(15);
            while !stop.exists() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(25));
            }
        }
        "modify-denied-only" => {
            fs::write(work.join("denied.txt"), b"leaked\n").unwrap();
        }
        other => panic!("unknown watch child mode {other}"),
    }
}

#[test]
fn agent_watch_streams_live_deltas_and_flags_out_of_scope_before_run_end() {
    let ord = ord_with_private_key_dir("agent-watch-live");
    init_repository(&ord);
    fs::create_dir_all(ord.work().join("allowed")).unwrap();
    fs::write(ord.work().join("allowed/ok.txt"), b"base\n").unwrap();
    fs::write(ord.work().join("denied.txt"), b"secret\n").unwrap();
    let save = ord.command(["save", "-m", "baseline"]).output().unwrap();
    assert!(save.status.success(), "{save:?}");

    let signal_dir = ord.work().join(".ord-test-signals");
    fs::create_dir_all(&signal_dir).unwrap();
    let ready_file = signal_dir.join("ready");
    let stop_file = signal_dir.join("stop");

    let mut agent_child = watch_child_command(
        &ord,
        "edit-then-wait",
        &["--scope", "allowed/**", "--on-scope-violation", "keep"],
    )
    .env("ORD_WATCH_READY_FILE", &ready_file)
    .env("ORD_WATCH_STOP_FILE", &stop_file)
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();

    // Wait for the child to write its uncommitted files while the run is still active.
    let deadline = Instant::now() + Duration::from_secs(10);
    while !ready_file.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(ready_file.exists(), "agent child did not become ready");

    // Start `ord agent watch --interval 25ms --stat --json` while the run is active.
    let mut watch_child = ord
        .command(["agent", "watch", "--interval", "25ms", "--stat", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let watch_stdout = watch_child.stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    let reader_handle = thread::spawn(move || {
        let mut reader = BufReader::new(watch_stdout);
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            if tx.send(std::mem::take(&mut line)).is_err() {
                break;
            }
        }
    });

    // Stream NDJSON lines until both live change events arrive, then release the agent child.
    let watch_deadline = Instant::now() + Duration::from_secs(10);
    let mut streamed_lines = Vec::new();
    let mut saw_allowed = false;
    let mut saw_denied = false;
    while !(saw_allowed && saw_denied) {
        let remaining = watch_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            let _ = fs::write(&stop_file, b"stop");
            let _ = watch_child.kill();
            let _ = watch_child.wait();
            let _ = agent_child.wait();
            panic!(
                "timed out waiting for live change events from `ord agent watch`; observed:\n{}",
                streamed_lines.concat()
            );
        }
        match rx.recv_timeout(remaining) {
            Ok(line) => {
                if line.contains("\"event\":\"change\"")
                    && line.contains("\"path\":\"allowed/ok.txt\"")
                {
                    saw_allowed = true;
                }
                if line.contains("\"event\":\"change\"") && line.contains("\"path\":\"denied.txt\"")
                {
                    saw_denied = true;
                }
                streamed_lines.push(line);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = fs::write(&stop_file, b"stop");
                let _ = watch_child.kill();
                let _ = watch_child.wait();
                let _ = agent_child.wait();
                panic!(
                    "timed out waiting for live change events from `ord agent watch`; observed:\n{}",
                    streamed_lines.concat()
                );
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    fs::write(&stop_file, b"stop").unwrap();

    // Drain remaining lines (including the final `ended` event) within the bounded deadline.
    loop {
        let remaining = watch_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            let _ = watch_child.kill();
            let _ = watch_child.wait();
            let _ = agent_child.wait();
            panic!(
                "timed out waiting for `ord agent watch` to exit after stop; observed:\n{}",
                streamed_lines.concat()
            );
        }
        match rx.recv_timeout(remaining) {
            Ok(line) => streamed_lines.push(line),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = watch_child.kill();
                let _ = watch_child.wait();
                let _ = agent_child.wait();
                panic!(
                    "timed out waiting for `ord agent watch` to exit after stop; observed:\n{}",
                    streamed_lines.concat()
                );
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    reader_handle.join().unwrap();

    let watch_out = watch_child.wait_with_output().unwrap();
    let agent_out = agent_child.wait_with_output().unwrap();
    assert!(
        watch_out.status.success(),
        "ord agent watch failed: {}",
        stderr(&watch_out)
    );
    // Agent exits non-zero because denied.txt is out of scope.
    assert!(!agent_out.status.success());

    let out_text = streamed_lines.concat();
    let lines: Vec<&str> = out_text.lines().collect();
    assert!(
        lines.len() >= 2,
        "expected at least change + ended NDJSON events, got: {out_text}"
    );
    assert!(
        lines.iter().any(|l| l.contains("\"event\":\"change\"")
            && l.contains("\"path\":\"allowed/ok.txt\"")
            && l.contains("\"in_scope\":true")),
        "expected in-scope allowed/ok.txt delta in NDJSON output: {out_text}"
    );
    assert!(
        lines.iter().any(|l| l.contains("\"event\":\"change\"")
            && l.contains("\"path\":\"denied.txt\"")
            && l.contains("\"out_of_scope\":true")),
        "expected out-of-scope denied.txt delta in NDJSON output: {out_text}"
    );
    assert!(
        lines
            .last()
            .is_some_and(|l| l.contains("\"event\":\"ended\"")),
        "expected final ended event: {out_text}"
    );
}

#[test]
fn agent_on_scope_violation_prompt_falls_back_to_revert_in_non_interactive_mode() {
    let ord = ord_with_private_key_dir("agent-scope-prompt-ni");
    init_repository(&ord);
    fs::write(ord.work().join("denied.txt"), b"original\n").unwrap();
    let save = ord.command(["save", "-m", "baseline"]).output().unwrap();
    assert!(save.status.success(), "{save:?}");

    let out = watch_child_command(
        &ord,
        "modify-denied-only",
        &["--scope", "allowed/**", "--on-scope-violation", "prompt"],
    )
    .env("ORD_NON_INTERACTIVE", "1")
    .output()
    .unwrap();
    assert!(!out.status.success(), "expected scope violation failure");
    assert_eq!(
        fs::read_to_string(ord.work().join("denied.txt")).unwrap(),
        "original\n",
        "non-interactive prompt mode must fail closed and revert out-of-scope files"
    );
    let ops = indexed_ops(&ord.work());
    assert!(
        ops.iter().any(|op| op.op_type == op_type::RUN_END),
        "RUN_END should still be recorded cleanly"
    );
}

#[test]
fn agent_policy_reports_on_scope_violation_and_remote_actions_with_source_layers() {
    let ord = ord_with_private_key_dir("agent-policy-remote");
    init_repository(&ord);

    // Default policy.
    let def_json = ord.command(["agent", "policy", "--json"]).output().unwrap();
    assert!(def_json.status.success(), "{def_json:?}");
    let dj = stdout(&def_json);
    assert!(dj.contains("\"on_scope_violation\":\"revert\""), "{dj}");
    assert!(
        dj.contains("\"on_scope_violation_source\":\"default\""),
        "{dj}"
    );
    assert!(dj.contains("\"remote_actions\":\"prompt\""), "{dj}");
    assert!(dj.contains("\"remote_actions_source\":\"default\""), "{dj}");

    let def_text = ord.command(["agent", "policy"]).output().unwrap();
    assert!(def_text.status.success(), "{def_text:?}");
    let dt = stdout(&def_text);
    assert!(dt.contains("on_scope_violation:"), "{dt}");
    assert!(dt.contains("remote_actions:"), "{dt}");
    assert!(dt.contains("prompt"), "{dt}");

    // Local override + profile override.
    let set1 = ord
        .command([
            "config",
            "set",
            "--local",
            "agent.on_scope_violation",
            "prompt",
        ])
        .output()
        .unwrap();
    assert!(set1.status.success(), "{set1:?}");
    let set2 = ord
        .command(["config", "set", "--local", "agent.remote_actions", "deny"])
        .output()
        .unwrap();
    assert!(set2.status.success(), "{set2:?}");
    let set3 = ord
        .command([
            "config",
            "set",
            "--local",
            "agent.profile.deploy.remote_actions",
            "allow",
        ])
        .output()
        .unwrap();
    assert!(set3.status.success(), "{set3:?}");

    let local_json = ord.command(["agent", "policy", "--json"]).output().unwrap();
    assert!(local_json.status.success(), "{local_json:?}");
    let lj = stdout(&local_json);
    assert!(lj.contains("\"on_scope_violation\":\"prompt\""), "{lj}");
    assert!(
        lj.contains("\"on_scope_violation_source\":\"local\""),
        "{lj}"
    );
    assert!(lj.contains("\"remote_actions\":\"deny\""), "{lj}");
    assert!(lj.contains("\"remote_actions_source\":\"local\""), "{lj}");

    let prof_json = ord
        .command(["agent", "policy", "--profile", "deploy", "--json"])
        .output()
        .unwrap();
    assert!(prof_json.status.success(), "{prof_json:?}");
    let pj = stdout(&prof_json);
    assert!(pj.contains("\"remote_actions\":\"allow\""), "{pj}");
    assert!(
        pj.contains("\"remote_actions_source\":\"profile:deploy (local)\""),
        "{pj}"
    );
}

#[cfg(unix)]
#[test]
fn remote_action_gates_block_push_and_pr_in_agent_run_and_preserve_dry_run_and_no_verify() {
    use pqvcs_cli_test_support::git::{git_ok, init_git};
    use pqvcs_cli_test_support::TestDir;
    use std::os::unix::fs::PermissionsExt;

    let ord = ord_with_private_key_dir("agent-remote-gates");
    init_git(&ord, "false");
    let init = ord.command(["init"]).output().unwrap();
    assert!(init.status.success(), "{init:?}");
    fs::write(ord.work().join("README.md"), "hello\n").unwrap();
    let save = ord.command(["save", "-m", "initial"]).output().unwrap();
    assert!(save.status.success(), "{save:?}");

    // Create a bare remote so `ord git push` has a real target when allowed.
    let remote_dir = TestDir::new("agent-remote-bare");
    let bare = Command::new("git")
        .args(["init", "--bare"])
        .arg(remote_dir.path())
        .output()
        .unwrap();
    assert!(bare.status.success(), "{bare:?}");
    git_ok(
        &ord,
        &[
            "remote",
            "add",
            "origin",
            remote_dir.path().to_str().unwrap(),
        ],
    );

    // Also add a fake `gh` executable to verify it is NOT called when blocked.
    let tools = TestDir::new_executable("agent-remote-gh");
    let gh_log = tools.path().join("gh.log");
    let gh = tools.path().join("fake-gh.sh");
    fs::write(
        &gh,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\nexit 0\n",
            gh_log.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&gh, fs::Permissions::from_mode(0o755)).unwrap();

    // Helper: run an `ord` subcommand inside an active `ord agent` session.
    let ord_bin = pqvcs_cli_test_support::binary();

    // 1. Default (`prompt`) in non-interactive mode blocks `ord git push` and `ord pr merge`.
    let push_blocked = ord
        .command([
            "agent",
            "--",
            ord_bin.to_str().unwrap(),
            "git",
            "push",
            "--json",
        ])
        .env("ORD_NON_INTERACTIVE", "1")
        .output()
        .unwrap();
    assert!(!push_blocked.status.success());
    let push_err = format!("{}{}", stdout(&push_blocked), stderr(&push_blocked));
    assert!(
        push_err.contains("agent_remote_action_blocked"),
        "expected agent_remote_action_blocked for git push, got: {push_err}"
    );

    let merge_blocked = ord
        .command([
            "agent",
            "--",
            ord_bin.to_str().unwrap(),
            "pr",
            "merge",
            "42",
            "--forge",
            "github",
            "--repo",
            "acme/widgets",
            "--json",
        ])
        .env("ORD_GH", &gh)
        .env("ORD_NON_INTERACTIVE", "1")
        .output()
        .unwrap();
    assert!(!merge_blocked.status.success());
    let merge_err = format!("{}{}", stdout(&merge_blocked), stderr(&merge_blocked));
    assert!(
        merge_err.contains("agent_remote_action_blocked"),
        "expected agent_remote_action_blocked for pr merge, got: {merge_err}"
    );
    assert!(
        !gh_log.exists(),
        "fake gh must not be invoked when pr merge is blocked"
    );

    // 2. `--dry-run` on `ord git push` and `ord pr merge` succeeds even when `remote_actions = deny`.
    let set_deny = ord
        .command(["config", "set", "--local", "agent.remote_actions", "deny"])
        .output()
        .unwrap();
    assert!(set_deny.status.success(), "{set_deny:?}");

    let push_dry = ord
        .command([
            "agent",
            "--",
            ord_bin.to_str().unwrap(),
            "git",
            "push",
            "--dry-run",
        ])
        .env("ORD_NON_INTERACTIVE", "1")
        .output()
        .unwrap();
    assert!(
        push_dry.status.success(),
        "git push --dry-run should succeed under deny: {}",
        stderr(&push_dry)
    );

    let merge_dry = ord
        .command([
            "agent",
            "--",
            ord_bin.to_str().unwrap(),
            "pr",
            "merge",
            "42",
            "--forge",
            "github",
            "--repo",
            "acme/widgets",
            "--dry-run",
        ])
        .env("ORD_GH", &gh)
        .env("ORD_NON_INTERACTIVE", "1")
        .output()
        .unwrap();
    assert!(
        merge_dry.status.success(),
        "pr merge --dry-run should succeed under deny: {}",
        stderr(&merge_dry)
    );

    // 3. `ord pr create` is blocked under `deny` before invoking gh.
    let create_blocked = ord
        .command([
            "agent",
            "--",
            ord_bin.to_str().unwrap(),
            "pr",
            "create",
            "--forge",
            "github",
            "--repo",
            "acme/widgets",
            "--head",
            "feat/test",
            "--base",
            "main",
            "--title",
            "Test",
            "--json",
        ])
        .env("ORD_GH", &gh)
        .env("ORD_NON_INTERACTIVE", "1")
        .output()
        .unwrap();
    assert!(!create_blocked.status.success());
    let create_err = format!("{}{}", stdout(&create_blocked), stderr(&create_blocked));
    assert!(
        create_err.contains("agent_remote_action_blocked"),
        "expected agent_remote_action_blocked for pr create, got: {create_err}"
    );
    assert!(
        !gh_log.exists(),
        "fake gh must not be invoked when pr create is blocked"
    );

    // 4. Setting `agent.remote_actions = allow` permits push and pr merge,
    //    while `ord git push --no-verify` remains unconditionally blocked.
    let set_allow = ord
        .command(["config", "set", "--local", "agent.remote_actions", "allow"])
        .output()
        .unwrap();
    assert!(set_allow.status.success(), "{set_allow:?}");

    let push_no_verify = ord
        .command([
            "agent",
            "--",
            ord_bin.to_str().unwrap(),
            "git",
            "push",
            "--no-verify",
            "--json",
        ])
        .env("ORD_NON_INTERACTIVE", "1")
        .output()
        .unwrap();
    assert!(!push_no_verify.status.success());
    let nv_err = format!("{}{}", stdout(&push_no_verify), stderr(&push_no_verify));
    assert!(
        nv_err.contains("agent_no_verify"),
        "expected agent_no_verify even when remote_actions = allow, got: {nv_err}"
    );

    let push_allowed = ord
        .command(["agent", "--", ord_bin.to_str().unwrap(), "git", "push"])
        .env("ORD_NON_INTERACTIVE", "1")
        .output()
        .unwrap();
    assert!(
        push_allowed.status.success(),
        "git push should succeed when remote_actions = allow: {}",
        stderr(&push_allowed)
    );

    let merge_allowed = ord
        .command([
            "agent",
            "--",
            ord_bin.to_str().unwrap(),
            "pr",
            "merge",
            "42",
            "--forge",
            "github",
            "--repo",
            "acme/widgets",
        ])
        .env("ORD_GH", &gh)
        .env("ORD_NON_INTERACTIVE", "1")
        .output()
        .unwrap();
    assert!(
        merge_allowed.status.success(),
        "pr merge should succeed when remote_actions = allow: {}",
        stderr(&merge_allowed)
    );
    assert!(
        fs::read_to_string(&gh_log).unwrap().contains("pr merge 42"),
        "expected fake gh to be called once allowed"
    );
}
