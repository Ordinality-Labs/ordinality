//! End-to-end integration tests for `ord agent watch`, `--on-scope-violation prompt`,
//! `agent.remote_actions` policy reporting, and remote-action approval gates on
//! `ord git push`, `ord pr create`, and `ord pr merge`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use std::{ffi::OsStr, fs};

use pqvcs_cli::test_env::EnvGuard;
use pqvcs_cli::test_forge::{ForgeCommandGuard, ForgeCommandOutput};
use pqvcs_cli_agent::commands::agent::test_hook::{AgentChildGuard, AgentChildOutcome};
use pqvcs_cli_git::git::binary::test_hook::{GitCommandGuard, GitCommandOutput};
use pqvcs_cli_test_support::{stderr, stdout};
use pqvcs_kernel::record::op_type;

use crate::backend_agent::{indexed_ops, init_repository, ord_with_private_key_dir};

fn bind_ord_env(key_dir: &Path, sign_key_dir: &Path, config_home: &Path) -> EnvGuard {
    let mut env = EnvGuard::new();
    env.remove("ORD_DEVICE_KEY_DIR");
    env.set("PQVCS_KEY_DIR", key_dir);
    env.set("PQVCS_SIGN_KEY_DIR", sign_key_dir);
    env.set("ORD_CONFIG_HOME", config_home);
    env.remove("ORD_AGENT_RUN");
    env.remove("ORD_AGENT_KEY");
    env
}

fn snapshot_buffer(buf: &Arc<Mutex<Vec<u8>>>) -> String {
    String::from_utf8_lossy(&buf.lock().unwrap_or_else(|e| e.into_inner())).into_owned()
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

    let (ready_tx, ready_rx) = mpsc::channel();
    let (stop_tx, stop_rx) = mpsc::channel();
    let key_dir = ord.key_dir().to_path_buf();
    let sign_key_dir = ord.sign_key_dir().to_path_buf();
    let config_home = ord.dir().join("config-home");
    let work_dir = ord.work().to_path_buf();

    let agent_thread = thread::spawn(move || {
        let _env = bind_ord_env(&key_dir, &sign_key_dir, &config_home);
        let _guard = AgentChildGuard::install(move |ctx| {
            fs::write(ctx.work_dir.join("allowed/ok.txt"), b"live allowed edit\n").unwrap();
            fs::write(ctx.work_dir.join("denied.txt"), b"live denied edit\n").unwrap();
            let _ = ready_tx.send(());
            let _ = stop_rx.recv_timeout(Duration::from_secs(15));
            AgentChildOutcome::exit(0)
        });
        pqvcs_cli::run_in_process(
            &work_dir,
            [
                "agent",
                "--scope",
                "allowed/**",
                "--on-scope-violation",
                "keep",
                "--",
                "in-process-watch-child",
            ],
        )
    });

    // Wait for the child to write its uncommitted files while the run is still active.
    ready_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("agent child did not become ready");

    // Start `ord agent watch --interval 25ms --stat --json` in-process while the run is active.
    let watch_out_shared = Arc::new(Mutex::new(Vec::<u8>::new()));
    let watch_err_shared = Arc::new(Mutex::new(Vec::<u8>::new()));
    let watch_out_buf = Arc::clone(&watch_out_shared);
    let watch_err_buf = Arc::clone(&watch_err_shared);
    let watch_key_dir = ord.key_dir().to_path_buf();
    let watch_sign_key_dir = ord.sign_key_dir().to_path_buf();
    let watch_config_home = ord.dir().join("config-home");
    let watch_work_dir = ord.work().to_path_buf();
    let watch_thread = thread::spawn(move || {
        let _env = bind_ord_env(&watch_key_dir, &watch_sign_key_dir, &watch_config_home);
        pqvcs_cli::run_in_process_with_buffers(
            &watch_work_dir,
            ["agent", "watch", "--interval", "25ms", "--stat", "--json"],
            watch_out_buf,
            watch_err_buf,
        )
    });

    // Poll the shared NDJSON buffer until both live change events arrive, then release the agent child.
    let watch_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let observed = snapshot_buffer(&watch_out_shared);
        let saw_allowed = observed.lines().any(|line| {
            line.contains("\"event\":\"change\"") && line.contains("\"path\":\"allowed/ok.txt\"")
        });
        let saw_denied = observed.lines().any(|line| {
            line.contains("\"event\":\"change\"") && line.contains("\"path\":\"denied.txt\"")
        });
        if saw_allowed && saw_denied {
            break;
        }
        if Instant::now() >= watch_deadline {
            let _ = stop_tx.send(());
            panic!(
                "timed out waiting for live change events from `ord agent watch`; observed:\n{observed}"
            );
        }
        thread::sleep(Duration::from_millis(10));
    }

    let _ = stop_tx.send(());

    let watch_code = watch_thread.join().unwrap();
    let agent_out = agent_thread.join().unwrap();
    assert_eq!(
        watch_code,
        0,
        "ord agent watch failed: {}",
        snapshot_buffer(&watch_err_shared)
    );
    // Agent exits non-zero because denied.txt is out of scope.
    assert_ne!(agent_out.exit_code, 0);

    let out_text = snapshot_buffer(&watch_out_shared);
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

    let _guard = AgentChildGuard::install(|ctx| {
        fs::write(ctx.work_dir.join("denied.txt"), b"leaked\n").unwrap();
        AgentChildOutcome::exit(0)
    });
    let out = ord.run_in_process_with_env(
        &ord.work(),
        [
            "agent",
            "--scope",
            "allowed/**",
            "--on-scope-violation",
            "prompt",
            "--",
            "in-process-prompt-child",
        ],
        &[("ORD_NON_INTERACTIVE", Some(OsStr::new("1")))],
    );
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

#[test]
fn remote_action_gates_block_push_and_pr_in_agent_run_and_preserve_dry_run_and_no_verify() {
    use pqvcs_cli_test_support::git::{git_ok, init_git};
    use pqvcs_cli_test_support::TestDir;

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

    // Intercept `gh` in-process to verify it is NOT called when blocked.
    let gh_calls = Arc::new(Mutex::new(Vec::<String>::new()));
    let gh_calls_hook = Arc::clone(&gh_calls);
    let _forge_guard = ForgeCommandGuard::install(move |_tool, args| {
        gh_calls_hook.lock().unwrap().push(args.join(" "));
        ForgeCommandOutput::ok("")
    });

    let run_in_agent_env = |args: &[&str]| {
        ord.run_in_process_with_env(
            &ord.work(),
            args,
            &[
                (
                    "ORD_AGENT_RUN",
                    Some(OsStr::new("0123456789abcdef0123456789abcdef")),
                ),
                ("ORD_AGENT_KEY", Some(OsStr::new("in-process-agent-key"))),
                ("ORD_NON_INTERACTIVE", Some(OsStr::new("1"))),
            ],
        )
    };

    // 1. Default (`prompt`) in non-interactive mode blocks `ord git push` (through `ord agent`)
    //    and `ord pr merge`.
    let push_blocked = {
        let _guard = AgentChildGuard::install(|ctx| {
            let out = pqvcs_cli::run_in_process(&ctx.work_dir, ["git", "push", "--json"]);
            AgentChildOutcome::with_output(out.exit_code, out.stdout, out.stderr)
        });
        ord.run_in_process_with_env(
            &ord.work(),
            ["agent", "--", "in-process-git-push"],
            &[("ORD_NON_INTERACTIVE", Some(OsStr::new("1")))],
        )
    };
    assert!(!push_blocked.status.success());
    let push_err = format!("{}{}", stdout(&push_blocked), stderr(&push_blocked));
    assert!(
        push_err.contains("agent_remote_action_blocked"),
        "expected agent_remote_action_blocked for git push, got: {push_err}"
    );
    let assert_run_op_counts = |expected: usize| {
        let ops = indexed_ops(&ord.work());
        assert_eq!(
            ops.iter()
                .filter(|op| op.op_type == op_type::RUN_START)
                .count(),
            expected
        );
        assert_eq!(
            ops.iter()
                .filter(|op| op.op_type == op_type::RUN_END)
                .count(),
            expected
        );
    };
    assert_run_op_counts(1);

    let merge_blocked = run_in_agent_env(&[
        "pr",
        "merge",
        "42",
        "--forge",
        "github",
        "--repo",
        "acme/widgets",
        "--json",
    ]);
    assert!(!merge_blocked.status.success());
    let merge_err = format!("{}{}", stdout(&merge_blocked), stderr(&merge_blocked));
    assert!(
        merge_err.contains("agent_remote_action_blocked"),
        "expected agent_remote_action_blocked for pr merge, got: {merge_err}"
    );
    assert!(
        gh_calls.lock().unwrap().is_empty(),
        "forge CLI must not be invoked when pr merge is blocked"
    );

    // 2. `--dry-run` on `ord git push` and `ord pr merge` succeeds even when `remote_actions = deny`.
    let set_deny = ord.run_in_process(["config", "set", "--local", "agent.remote_actions", "deny"]);
    assert!(set_deny.status.success(), "{set_deny:?}");

    let push_dry = run_in_agent_env(&["git", "push", "--dry-run"]);
    assert!(
        push_dry.status.success(),
        "git push --dry-run should succeed under deny: {}",
        stderr(&push_dry)
    );

    let merge_dry = run_in_agent_env(&[
        "pr",
        "merge",
        "42",
        "--forge",
        "github",
        "--repo",
        "acme/widgets",
        "--dry-run",
    ]);
    assert!(
        merge_dry.status.success(),
        "pr merge --dry-run should succeed under deny: {}",
        stderr(&merge_dry)
    );

    // 3. `ord pr create` is blocked under `deny` before invoking gh.
    let create_blocked = run_in_agent_env(&[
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
    ]);
    assert!(!create_blocked.status.success());
    let create_err = format!("{}{}", stdout(&create_blocked), stderr(&create_blocked));
    assert!(
        create_err.contains("agent_remote_action_blocked"),
        "expected agent_remote_action_blocked for pr create, got: {create_err}"
    );
    assert!(
        gh_calls.lock().unwrap().is_empty(),
        "forge CLI must not be invoked when pr create is blocked"
    );

    // 4. Setting `agent.remote_actions = allow` permits push (through `ord agent`) and pr merge,
    //    while `ord git push --no-verify` remains unconditionally blocked.
    let set_allow =
        ord.run_in_process(["config", "set", "--local", "agent.remote_actions", "allow"]);
    assert!(set_allow.status.success(), "{set_allow:?}");

    let push_no_verify = run_in_agent_env(&["git", "push", "--no-verify", "--json"]);
    assert!(!push_no_verify.status.success());
    let nv_err = format!("{}{}", stdout(&push_no_verify), stderr(&push_no_verify));
    assert!(
        nv_err.contains("agent_no_verify"),
        "expected agent_no_verify even when remote_actions = allow, got: {nv_err}"
    );

    let push_allowed = {
        let _guard = AgentChildGuard::install(|ctx| {
            let out = pqvcs_cli::run_in_process(&ctx.work_dir, ["git", "push", "origin", "main"]);
            AgentChildOutcome::with_output(out.exit_code, out.stdout, out.stderr)
        });
        ord.run_in_process(["agent", "--", "in-process-git-push-allowed"])
    };
    assert!(
        push_allowed.status.success(),
        "git push should succeed when remote_actions = allow: {}",
        stderr(&push_allowed)
    );
    assert_run_op_counts(2);

    let merge_allowed = run_in_agent_env(&[
        "pr",
        "merge",
        "42",
        "--forge",
        "github",
        "--repo",
        "acme/widgets",
    ]);
    assert!(
        merge_allowed.status.success(),
        "pr merge should succeed when remote_actions = allow: {}",
        stderr(&merge_allowed)
    );
    assert!(
        gh_calls
            .lock()
            .unwrap()
            .iter()
            .any(|call| call.contains("pr merge 42")),
        "expected forge CLI to be called once allowed: {:?}",
        gh_calls.lock().unwrap()
    );
}

#[test]
fn remote_action_gates_block_all_pr_lifecycle_stack_sync_and_lfs_push() {
    use pqvcs_cli_test_support::git::{git_ok, init_git};
    use pqvcs_cli_test_support::TestDir;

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

    let gh_log = Arc::new(Mutex::new(Vec::<String>::new()));
    let gh_mut_log = Arc::new(Mutex::new(Vec::<String>::new()));
    let sync_s2_targets_main = Arc::new(AtomicBool::new(false));
    let gh_log_hook = Arc::clone(&gh_log);
    let gh_mut_log_hook = Arc::clone(&gh_mut_log);
    let sync_s2_targets_main_hook = Arc::clone(&sync_s2_targets_main);
    let _forge_guard = ForgeCommandGuard::install(move |_tool, args| {
        let joined = args.join(" ");
        gh_log_hook.lock().unwrap().push(joined.clone());
        let cmd = (
            args.first().map(String::as_str),
            args.get(1).map(String::as_str),
        );
        if sync_s2_targets_main_hook.load(Ordering::SeqCst) {
            return match cmd {
                (Some("pr"), Some("list")) => ForgeCommandOutput::ok(
                    "21\tLayer 2\tOPEN\talice\tmain\tfeat/s2\tbbbb\thttps://github.com/acme/widgets/pull/21\tbody2\n",
                ),
                (Some("pr"), Some("edit")) => {
                    gh_mut_log_hook.lock().unwrap().push(joined);
                    ForgeCommandOutput::err(1, "")
                }
                _ => ForgeCommandOutput::ok(""),
            };
        }
        match cmd {
            (Some("pr"), Some("list")) => {
                if joined.contains("--head feat/s1") {
                    ForgeCommandOutput::ok(
                        "20\tLayer 1\tMERGED\talice\tmain\tfeat/s1\taaaa\thttps://github.com/acme/widgets/pull/20\tbody1\n",
                    )
                } else if joined.contains("--head feat/s2") {
                    ForgeCommandOutput::ok(
                        "21\tLayer 2\tOPEN\talice\tfeat/s1\tfeat/s2\tbbbb\thttps://github.com/acme/widgets/pull/21\tbody2\n",
                    )
                } else {
                    ForgeCommandOutput::ok("")
                }
            }
            (
                Some("pr"),
                Some("edit" | "close" | "reopen" | "ready" | "review" | "merge" | "create"),
            ) => {
                gh_mut_log_hook.lock().unwrap().push(joined);
                ForgeCommandOutput::ok("https://github.com/acme/widgets/pull/42\n")
            }
            _ => ForgeCommandOutput::ok(""),
        }
    });

    // In-process Git interceptor: handles `git lfs ...` without requiring git-lfs,
    // logs `git push`, and delegates all other git invocations to real git.
    let git_push_log = Arc::new(Mutex::new(Vec::<String>::new()));
    let git_lfs_log = Arc::new(Mutex::new(Vec::<String>::new()));
    let git_push_log_hook = Arc::clone(&git_push_log);
    let git_lfs_log_hook = Arc::clone(&git_lfs_log);
    let _git_guard = GitCommandGuard::install(move |args| {
        if args.iter().any(|arg| arg == "lfs") {
            git_lfs_log_hook.lock().unwrap().push(args.join(" "));
            return Some(GitCommandOutput::ok(""));
        }
        if args.iter().any(|arg| arg == "push") {
            git_push_log_hook.lock().unwrap().push(args.join(" "));
        }
        None
    });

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
                ("ORD_NON_INTERACTIVE", Some(OsStr::new("1"))),
            ],
        )
    };

    // Set `agent.remote_actions = deny`.
    let set_deny = ord.run_in_process(["config", "set", "--local", "agent.remote_actions", "deny"]);
    assert!(set_deny.status.success(), "{set_deny:?}");

    // 1. All mutating PR lifecycle, review, stack merge, and git lfs push commands block
    //    with `agent_remote_action_blocked` and zero calls to forge `gh` or `git lfs push`.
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
        gh_log.lock().unwrap().is_empty(),
        "forge gh must receive zero calls when PR commands are blocked: {:?}",
        gh_log.lock().unwrap()
    );
    assert!(
        git_lfs_log.lock().unwrap().is_empty(),
        "git lfs must receive zero calls when git lfs push is blocked"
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
        git_lfs_log
            .lock()
            .unwrap()
            .iter()
            .any(|call| call.contains("lfs status")),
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
        git_push_log.lock().unwrap().is_empty(),
        "git push must not run when pr sync is blocked"
    );
    assert!(
        gh_mut_log.lock().unwrap().is_empty(),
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
    let gh_mut_contents = gh_mut_log.lock().unwrap().join("\n");
    for needle in [
        "pr review 42",
        "pr edit 42",
        "pr close 42",
        "pr reopen 42",
        "pr ready 42",
    ] {
        assert!(
            gh_mut_contents.contains(needle),
            "expected forge gh to record '{needle}', got:\n{gh_mut_contents}"
        );
    }
    assert!(
        git_lfs_log
            .lock()
            .unwrap()
            .iter()
            .any(|call| call.contains("lfs push origin main")),
        "expected git lfs push to run once allowed"
    );

    // 5. Local-only `ord pr sync --no-push` with no pending PR edits succeeds even under `deny`.
    let set_deny_again =
        ord.run_in_process(["config", "set", "--local", "agent.remote_actions", "deny"]);
    assert!(set_deny_again.status.success(), "{set_deny_again:?}");

    // Update forge hook so `feat/s2` already targets `main` with no body edits needed.
    sync_s2_targets_main.store(true, Ordering::SeqCst);

    let local_only_sync = run_agent(&["pr", "sync", "--no-push"], true);
    assert!(
        local_only_sync.status.success(),
        "local-only pr sync --no-push with no PR edits must succeed under deny: {}",
        stderr(&local_only_sync)
    );
}
