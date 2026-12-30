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
    let save = ord.run_in_process(["save", "-m", "baseline"]);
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
    let save = ord.run_in_process(["save", "-m", "baseline"]);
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
    let def_json = ord.run_in_process(["agent", "policy", "--json"]);
    assert!(def_json.status.success(), "{def_json:?}");
    let dj = stdout(&def_json);
    assert!(dj.contains("\"on_scope_violation\":\"revert\""), "{dj}");
    assert!(
        dj.contains("\"on_scope_violation_source\":\"default\""),
        "{dj}"
    );
    assert!(dj.contains("\"remote_actions\":\"prompt\""), "{dj}");
    assert!(dj.contains("\"remote_actions_source\":\"default\""), "{dj}");

    let def_text = ord.run_in_process(["agent", "policy"]);
    assert!(def_text.status.success(), "{def_text:?}");
    let dt = stdout(&def_text);
    assert!(dt.contains("on_scope_violation:"), "{dt}");
    assert!(dt.contains("remote_actions:"), "{dt}");
    assert!(dt.contains("prompt"), "{dt}");

    // Local override + profile override.
    let set1 = ord.run_in_process([
        "config",
        "set",
        "--local",
        "agent.on_scope_violation",
        "prompt",
    ]);
    assert!(set1.status.success(), "{set1:?}");
    let set2 = ord.run_in_process(["config", "set", "--local", "agent.remote_actions", "deny"]);
    assert!(set2.status.success(), "{set2:?}");
    let set3 = ord.run_in_process([
        "config",
        "set",
        "--local",
        "agent.profile.deploy.remote_actions",
        "allow",
    ]);
    assert!(set3.status.success(), "{set3:?}");

    let local_json = ord.run_in_process(["agent", "policy", "--json"]);
    assert!(local_json.status.success(), "{local_json:?}");
    let lj = stdout(&local_json);
    assert!(lj.contains("\"on_scope_violation\":\"prompt\""), "{lj}");
    assert!(
        lj.contains("\"on_scope_violation_source\":\"local\""),
        "{lj}"
    );
    assert!(lj.contains("\"remote_actions\":\"deny\""), "{lj}");
    assert!(lj.contains("\"remote_actions_source\":\"local\""), "{lj}");

    let prof_json = ord.run_in_process(["agent", "policy", "--profile", "deploy", "--json"]);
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
    use std::ffi::OsStr;
    use std::os::unix::fs::PermissionsExt;

    let ord = ord_with_private_key_dir("agent-remote-gates");
    init_git(&ord, "false");
    let init = ord.run_in_process(["init"]);
    assert!(init.status.success(), "{init:?}");
    fs::write(ord.work().join("README.md"), "hello\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "initial"]);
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

    // Helper: real `ord` binary for the 2 end-to-end `ord agent -- <ord_bin>` smoke assertions,
    // plus an in-process agent-env helper for the repeated remote-action gate matrix checks.
    let ord_bin = pqvcs_cli_test_support::binary();
    let run_in_agent_env = |args: &[&str], with_gh: bool| {
        let mut env: Vec<(&str, Option<&OsStr>)> = vec![
            (
                "ORD_AGENT_RUN",
                Some(OsStr::new("0123456789abcdef0123456789abcdef")),
            ),
            ("ORD_AGENT_KEY", Some(OsStr::new("in-process-agent-key"))),
            ("ORD_NON_INTERACTIVE", Some(OsStr::new("1"))),
        ];
        if with_gh {
            env.push(("ORD_GH", Some(gh.as_os_str())));
        }
        ord.run_in_process_with_env(&ord.work(), args, &env)
    };

    // 1. Default (`prompt`) in non-interactive mode blocks `ord git push` (real subprocess smoke #1)
    //    and `ord pr merge`.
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
    let ops_after_blocked = indexed_ops(&ord.work());
    assert!(
        ops_after_blocked
            .iter()
            .any(|op| op.op_type == op_type::RUN_START)
            && ops_after_blocked
                .iter()
                .any(|op| op.op_type == op_type::RUN_END),
        "expected real ord agent subprocess smoke to log RUN_START and RUN_END"
    );

    let merge_blocked = run_in_agent_env(
        &[
            "pr",
            "merge",
            "42",
            "--forge",
            "github",
            "--repo",
            "acme/widgets",
            "--json",
        ],
        true,
    );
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
    let set_deny = ord.run_in_process(["config", "set", "--local", "agent.remote_actions", "deny"]);
    assert!(set_deny.status.success(), "{set_deny:?}");

    let push_dry = run_in_agent_env(&["git", "push", "--dry-run"], false);
    assert!(
        push_dry.status.success(),
        "git push --dry-run should succeed under deny: {}",
        stderr(&push_dry)
    );

    let merge_dry = run_in_agent_env(
        &[
            "pr",
            "merge",
            "42",
            "--forge",
            "github",
            "--repo",
            "acme/widgets",
            "--dry-run",
        ],
        true,
    );
    assert!(
        merge_dry.status.success(),
        "pr merge --dry-run should succeed under deny: {}",
        stderr(&merge_dry)
    );

    // 3. `ord pr create` is blocked under `deny` before invoking gh.
    let create_blocked = run_in_agent_env(
        &[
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
        ],
        true,
    );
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

    // 4. Setting `agent.remote_actions = allow` permits push (real subprocess smoke #2) and pr merge,
    //    while `ord git push --no-verify` remains unconditionally blocked.
    let set_allow =
        ord.run_in_process(["config", "set", "--local", "agent.remote_actions", "allow"]);
    assert!(set_allow.status.success(), "{set_allow:?}");

    let push_no_verify = run_in_agent_env(&["git", "push", "--no-verify", "--json"], false);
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
    let ops_after_allowed = indexed_ops(&ord.work());
    assert_eq!(
        ops_after_allowed
            .iter()
            .filter(|op| op.op_type == op_type::RUN_START)
            .count(),
        2,
        "expected both real ord agent subprocess smoke runs to log RUN_START"
    );
    assert_eq!(
        ops_after_allowed
            .iter()
            .filter(|op| op.op_type == op_type::RUN_END)
            .count(),
        2,
        "expected both real ord agent subprocess smoke runs to log RUN_END"
    );

    let merge_allowed = run_in_agent_env(
        &[
            "pr",
            "merge",
            "42",
            "--forge",
            "github",
            "--repo",
            "acme/widgets",
        ],
        true,
    );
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

#[cfg(unix)]
#[test]
fn remote_action_gates_block_all_pr_lifecycle_stack_sync_and_lfs_push() {
    use pqvcs_cli_test_support::git::{git_ok, init_git};
    use pqvcs_cli_test_support::TestDir;
    use std::ffi::OsStr;
    use std::os::unix::fs::PermissionsExt;

    let ord = ord_with_private_key_dir("agent-remote-gates-all");
    init_git(&ord, "false");
    let init = ord.run_in_process(["init"]);
    assert!(init.status.success(), "{init:?}");
    fs::write(ord.work().join("README.md"), "hello\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "initial"]);
    assert!(save.status.success(), "{save:?}");

    let remote_dir = TestDir::new("agent-remote-gates-all-bare");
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
    git_ok(&ord, &["push", "-u", "origin", "main"]);

    // Create a 2-branch stack so `pr merge --stack` and `pr sync` have real local stack branches.
    let sw1 = ord.run_in_process(["switch", "-c", "feat/s1"]);
    assert!(sw1.status.success(), "{sw1:?}");
    fs::write(ord.work().join("s1.txt"), "s1\n").unwrap();
    let save1 = ord.run_in_process(["save", "-m", "layer 1"]);
    assert!(save1.status.success(), "{save1:?}");

    let sw2 = ord.run_in_process(["switch", "-c", "feat/s2"]);
    assert!(sw2.status.success(), "{sw2:?}");
    fs::write(ord.work().join("s2.txt"), "s2\n").unwrap();
    let save2 = ord.run_in_process(["save", "-m", "layer 2"]);
    assert!(save2.status.success(), "{save2:?}");

    git_ok(&ord, &["push", "origin", "feat/s1", "feat/s2"]);

    let tools = TestDir::new_executable("agent-remote-gates-all-tools");
    let gh_log = tools.path().join("gh.log");
    let gh_mut_log = tools.path().join("gh-mut.log");
    let gh = tools.path().join("fake-gh.sh");
    fs::write(
        &gh,
        format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> "{gh_log}"
case "$1 $2" in
  "pr list")
    case "$*" in
      *"--head feat/s1"*)
        printf '20\tLayer 1\tMERGED\talice\tmain\tfeat/s1\taaaa\thttps://github.com/acme/widgets/pull/20\tbody1\n'
        ;;
      *"--head feat/s2"*)
        printf '21\tLayer 2\tOPEN\talice\tfeat/s1\tfeat/s2\tbbbb\thttps://github.com/acme/widgets/pull/21\tbody2\n'
        ;;
    esac
    exit 0
    ;;
  "pr edit"|"pr close"|"pr reopen"|"pr ready"|"pr review"|"pr merge"|"pr create")
    printf '%s\n' "$*" >> "{gh_mut_log}"
    printf 'https://github.com/acme/widgets/pull/42\n'
    exit 0
    ;;
esac
exit 0
"#,
            gh_log = gh_log.display(),
            gh_mut_log = gh_mut_log.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&gh, fs::Permissions::from_mode(0o755)).unwrap();

    // Fake `git` wrapper that logs `push` and `lfs push`, handles `lfs status`/`lfs push`
    // without requiring git-lfs to be installed, and delegates everything else to real git.
    let real_git = Command::new("which")
        .arg("git")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap();
    let git_push_log = tools.path().join("git-push.log");
    let git_lfs_log = tools.path().join("git-lfs.log");
    let fake_git = tools.path().join("fake-git.sh");
    fs::write(
        &fake_git,
        format!(
            r#"#!/bin/sh
case " $* " in
  *" lfs "*)
    printf '%s\n' "$*" >> "{git_lfs_log}"
    exit 0
    ;;
  *" push "*)
    printf '%s\n' "$*" >> "{git_push_log}"
    exec "{real_git}" "$@"
    ;;
esac
exec "{real_git}" "$@"
"#,
            git_push_log = git_push_log.display(),
            git_lfs_log = git_lfs_log.display(),
            real_git = real_git,
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_git, fs::Permissions::from_mode(0o755)).unwrap();

    let agent_run = [0x42u8; 16];
    let agent_run_hex = hex::encode(agent_run);
    let agent_key_text = {
        let repo =
            pqvcs_cli::repo::Repo::open(&ord.work(), pqvcs_cli::repo::LockMode::Write).unwrap();
        let device = pqvcs_cli::keys::device_signer(
            &repo,
            &pqvcs_cli_test_support::key_store(&ord),
            &mut std::io::sink(),
        )
        .unwrap();
        let (key_pair, secret) =
            pqvcs_kernel::crypto::KeyPair::generate_exportable(repo.config().profile).unwrap();
        let key_text = secret.to_text().unwrap();
        let _ = pqvcs_cli_test_support::agent_signer_with_key(
            &repo,
            &device,
            key_pair,
            agent_run,
            b"local:remote-gate-matrix",
            true,
        );
        key_text
    };

    let run_agent = |subargs: &[&str], with_forge: bool| {
        let mut cmd_args: Vec<&str> = subargs.to_vec();
        if with_forge {
            cmd_args.extend_from_slice(&["--forge", "github", "--repo", "acme/widgets"]);
        }
        ord.run_in_process_with_env(
            &ord.work(),
            &cmd_args,
            &[
                ("ORD_AGENT_RUN", Some(OsStr::new(&agent_run_hex))),
                ("ORD_AGENT_KEY", Some(OsStr::new(agent_key_text.as_str()))),
                ("ORD_GH", Some(gh.as_os_str())),
                ("ORD_GIT", Some(fake_git.as_os_str())),
                ("ORD_NON_INTERACTIVE", Some(OsStr::new("1"))),
            ],
        )
    };

    // Set `agent.remote_actions = deny`.
    let set_deny = ord.run_in_process(["config", "set", "--local", "agent.remote_actions", "deny"]);
    assert!(set_deny.status.success(), "{set_deny:?}");

    // 1. All mutating PR lifecycle, review, stack merge, and git lfs push commands block
    //    with `agent_remote_action_blocked` and zero calls to fake `gh` or `git lfs push`.
    let blocked_cases: &[(&str, &[&str], bool)] = &[
        (
            "pr review",
            &["pr", "review", "42", "--approve", "--json"],
            true,
        ),
        (
            "pr edit",
            &["pr", "edit", "42", "--title", "Updated", "--json"],
            true,
        ),
        ("pr close", &["pr", "close", "42", "--json"], true),
        ("pr reopen", &["pr", "reopen", "42", "--json"], true),
        ("pr ready", &["pr", "ready", "42", "--json"], true),
        (
            "pr reply",
            &[
                "pr",
                "reply",
                "42",
                "--thread",
                "PRRT_kwDO123",
                "--body",
                "Addressed",
                "--json",
            ],
            true,
        ),
        (
            "pr resolve-thread",
            &[
                "pr",
                "resolve-thread",
                "42",
                "--thread",
                "PRRT_kwDO123",
                "--json",
            ],
            true,
        ),
        (
            "pr merge --stack",
            &["pr", "merge", "--stack", "--json"],
            true,
        ),
        (
            "git lfs push",
            &["git", "lfs", "push", "origin", "main"],
            false,
        ),
    ];
    for (label, subargs, with_forge) in blocked_cases {
        let out = run_agent(subargs, *with_forge);
        assert!(
            !out.status.success(),
            "expected {label} to be blocked under deny"
        );
        let combined = format!("{}{}", stdout(&out), stderr(&out));
        assert!(
            combined.contains("agent_remote_action_blocked")
                || combined.contains("agent.remote_actions = deny"),
            "expected agent_remote_action_blocked diagnostic for {label}, got: {combined}"
        );
    }
    assert!(
        !gh_log.exists(),
        "fake gh must receive zero calls when PR commands are blocked: {:?}",
        fs::read_to_string(&gh_log)
    );
    assert!(
        !git_lfs_log.exists(),
        "fake git lfs must receive zero calls when git lfs push is blocked"
    );

    // 2. `--dry-run` on PR commands and read-only `git lfs status` succeed under `deny`.
    let dry_run_cases: &[(&str, &[&str], bool)] = &[
        (
            "pr review --dry-run",
            &["pr", "review", "42", "--approve", "--dry-run"],
            true,
        ),
        (
            "pr edit --dry-run",
            &["pr", "edit", "42", "--title", "Updated", "--dry-run"],
            true,
        ),
        (
            "pr close --dry-run",
            &["pr", "close", "42", "--dry-run"],
            true,
        ),
        (
            "pr reopen --dry-run",
            &["pr", "reopen", "42", "--dry-run"],
            true,
        ),
        (
            "pr ready --dry-run",
            &["pr", "ready", "42", "--dry-run"],
            true,
        ),
        ("pr sync --dry-run", &["pr", "sync", "--dry-run"], true),
        ("git lfs status", &["git", "lfs", "status"], false),
    ];
    for (label, subargs, with_forge) in dry_run_cases {
        let out = run_agent(subargs, *with_forge);
        assert!(
            out.status.success(),
            "expected {label} to succeed under deny: {}",
            stderr(&out)
        );
    }
    assert!(
        fs::read_to_string(&git_lfs_log)
            .unwrap_or_default()
            .contains("lfs status"),
        "expected git lfs status to run without blocking"
    );

    // 3. `ord pr sync` blocks before any `git push` or `gh pr edit` when remote mutations are planned.
    let sync_blocked = run_agent(&["pr", "sync", "--json"], true);
    assert!(
        !sync_blocked.status.success(),
        "pr sync with pending push/edit must block under deny"
    );
    let sync_err = format!("{}{}", stdout(&sync_blocked), stderr(&sync_blocked));
    assert!(
        sync_err.contains("agent_remote_action_blocked"),
        "expected agent_remote_action_blocked for pr sync, got: {sync_err}"
    );
    assert!(
        !git_push_log.exists(),
        "git push must not run when pr sync is blocked"
    );
    assert!(
        !gh_mut_log.exists(),
        "gh pr edit must not run when pr sync is blocked"
    );

    // 4. Under `agent.remote_actions = allow`, all blocked commands succeed and invoke fake tools.
    let set_allow =
        ord.run_in_process(["config", "set", "--local", "agent.remote_actions", "allow"]);
    assert!(set_allow.status.success(), "{set_allow:?}");

    let allowed_cases: &[(&str, &[&str], bool)] = &[
        ("pr review", &["pr", "review", "42", "--approve"], true),
        ("pr edit", &["pr", "edit", "42", "--title", "Updated"], true),
        ("pr close", &["pr", "close", "42"], true),
        ("pr reopen", &["pr", "reopen", "42"], true),
        ("pr ready", &["pr", "ready", "42"], true),
        (
            "git lfs push",
            &["git", "lfs", "push", "origin", "main"],
            false,
        ),
    ];
    for (label, subargs, with_forge) in allowed_cases {
        let out = run_agent(subargs, *with_forge);
        assert!(
            out.status.success(),
            "expected {label} to succeed under allow: {}",
            stderr(&out)
        );
    }
    let gh_mut_contents = fs::read_to_string(&gh_mut_log).unwrap_or_default();
    for needle in [
        "pr review 42",
        "pr edit 42",
        "pr close 42",
        "pr reopen 42",
        "pr ready 42",
    ] {
        assert!(
            gh_mut_contents.contains(needle),
            "expected fake gh to record '{needle}', got:\n{gh_mut_contents}"
        );
    }
    assert!(
        fs::read_to_string(&git_lfs_log)
            .unwrap_or_default()
            .contains("lfs push origin main"),
        "expected fake git lfs push to run once allowed"
    );

    // 5. Local-only `ord pr sync --no-push` with no pending PR edits succeeds even under `deny`.
    let set_deny_again =
        ord.run_in_process(["config", "set", "--local", "agent.remote_actions", "deny"]);
    assert!(set_deny_again.status.success(), "{set_deny_again:?}");

    // Update fake gh so `feat/s2` already targets `main` with no body edits needed.
    fs::write(
        &gh,
        format!(
            r#"#!/bin/sh
printf '%s\n' "$*" >> "{gh_log}"
case "$1 $2" in
  "pr list")
    printf '21\tLayer 2\tOPEN\talice\tmain\tfeat/s2\tbbbb\thttps://github.com/acme/widgets/pull/21\tbody2\n'
    exit 0
    ;;
  "pr edit")
    printf '%s\n' "$*" >> "{gh_mut_log}"
    exit 1
    ;;
esac
exit 0
"#,
            gh_log = gh_log.display(),
            gh_mut_log = gh_mut_log.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&gh, fs::Permissions::from_mode(0o755)).unwrap();

    let local_only_sync = run_agent(&["pr", "sync", "--no-push"], true);
    assert!(
        local_only_sync.status.success(),
        "local-only pr sync --no-push with no PR edits must succeed under deny: {}",
        stderr(&local_only_sync)
    );
}
