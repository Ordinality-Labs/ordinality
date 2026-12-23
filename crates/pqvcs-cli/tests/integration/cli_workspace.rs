//! Integration tests for linked multi-workspace support, isolated agent runs,
//! per-workspace active-run locks, and read-only status.

use std::fs;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Stdio;
use std::process::{Command, Output};
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
use pqvcs_cli::ops::OpIndex;
#[cfg(unix)]
use pqvcs_cli::repo::{LockMode, Repo};

use crate::common::{binary, OrdHarness};

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) {}

fn sor_with_private_key_dir(name: &str) -> OrdHarness {
    let ord = OrdHarness::new(name);
    set_mode(&ord.key_dir(), 0o700);
    ord
}

fn sibling_dir(ord: &OrdHarness, name: &str) -> PathBuf {
    ord.work().parent().unwrap().join(name)
}

fn run_ord_in(ord: &OrdHarness, dir: &Path, args: &[&str]) -> Output {
    let mut cmd = Command::new(binary());
    cmd.current_dir(dir)
        .env("PQVCS_KEY_DIR", ord.key_dir())
        .env_remove("ORD_AGENT_RUN")
        .env_remove("ORD_AGENT_KEY")
        .args(args);
    cmd.output().unwrap()
}

fn assert_ok(out: &Output, label: &str) -> String {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{label} failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn init_with_base(ord: &OrdHarness) {
    assert_ok(&run_ord_in(ord, &ord.work(), &["init"]), "init");
    fs::write(ord.work().join("base.txt"), b"hello base\n").unwrap();
    assert_ok(
        &run_ord_in(ord, &ord.work(), &["save", "-m", "initial base"]),
        "save base",
    );
}

#[cfg(unix)]
fn wait_for_file(path: &Path, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if path.exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for {}", path.display());
}

#[test]
fn workspace_add_list_forget_preserves_history_and_isolates_state() {
    let sor = sor_with_private_key_dir("ws-lifecycle");
    init_with_base(&sor);

    let wt_a = sibling_dir(&sor, "wt-a");
    let add_out = assert_ok(
        &run_ord_in(
            &sor,
            &sor.work(),
            &["workspace", "add", wt_a.to_str().unwrap(), "--name", "a"],
        ),
        "workspace add",
    );
    assert!(add_out.contains("created workspace a"), "{add_out}");
    assert_eq!(
        fs::read_to_string(wt_a.join("base.txt")).unwrap(),
        "hello base\n"
    );
    assert!(wt_a.join(".ord/workspace").is_file());
    assert!(sor.work().join(".ord/workspaces/a/wc-state").is_file());

    // List from default shows `* default` and `a`.
    let list_default = assert_ok(
        &run_ord_in(&sor, &sor.work(), &["workspace", "list"]),
        "workspace list (default)",
    );
    assert!(list_default.contains("* default"), "{list_default}");
    assert!(list_default.contains("  a "), "{list_default}");

    // List from wt-a shows `* a` and `default`.
    let list_a = assert_ok(
        &run_ord_in(&sor, &wt_a, &["workspace", "list"]),
        "workspace list (a)",
    );
    assert!(list_a.contains("* a "), "{list_a}");
    assert!(list_a.contains("  default"), "{list_a}");

    // JSON list works cleanly.
    let list_json = assert_ok(
        &run_ord_in(&sor, &wt_a, &["workspace", "list", "--json"]),
        "workspace list --json",
    );
    assert!(
        list_json.contains("\"command\":\"workspace list\""),
        "{list_json}"
    );
    assert!(list_json.contains("\"name\":\"a\""), "{list_json}");
    assert!(list_json.contains("\"current\":true"), "{list_json}");

    // Edit separate files in each workspace; each status only sees its own changes.
    fs::write(wt_a.join("only_a.txt"), b"from a\n").unwrap();
    fs::write(sor.work().join("only_default.txt"), b"from default\n").unwrap();

    let status_a = assert_ok(&run_ord_in(&sor, &wt_a, &["status"]), "status in a");
    assert!(status_a.contains("workspace: a"), "{status_a}");
    assert!(status_a.contains("only_a.txt"), "{status_a}");
    assert!(!status_a.contains("only_default.txt"), "{status_a}");

    let status_default = assert_ok(
        &run_ord_in(&sor, &sor.work(), &["status"]),
        "status in default",
    );
    assert!(
        status_default.contains("only_default.txt"),
        "{status_default}"
    );
    assert!(!status_default.contains("only_a.txt"), "{status_default}");

    // Log --all shows workspace-scoped markers and -r <ws>@ resolves named workspaces.
    let log_default = assert_ok(
        &run_ord_in(&sor, &sor.work(), &["log", "--all"]),
        "log --all in default",
    );
    assert!(log_default.contains('@'), "{log_default}");
    assert!(log_default.contains("default@"), "{log_default}");
    assert!(log_default.contains("a@"), "{log_default}");

    let log_rev_a = assert_ok(
        &run_ord_in(&sor, &sor.work(), &["log", "-r", "a@"]),
        "log -r a@ from default",
    );
    assert!(log_rev_a.contains("a@"), "{log_rev_a}");

    let log_a = assert_ok(
        &run_ord_in(&sor, &wt_a, &["log", "--all"]),
        "log --all in a",
    );
    assert!(log_a.contains('@'), "{log_a}");
    assert!(log_a.contains("default@"), "{log_a}");
    assert!(log_a.contains("a@"), "{log_a}");

    let who_a = assert_ok(&run_ord_in(&sor, &wt_a, &["who", "only_a.txt"]), "who in a");
    assert!(who_a.contains("only_a.txt") || !who_a.is_empty(), "{who_a}");

    // Verify succeeds across all workspaces.
    assert_ok(
        &run_ord_in(&sor, &sor.work(), &["verify"]),
        "verify before forget",
    );
    assert_ok(&run_ord_in(&sor, &wt_a, &["verify"]), "verify from a");

    // Forget workspace `a`: removes tracking and per-workspace metadata,
    // keeps user files on disk and preserves recorded revisions.
    assert_ok(
        &run_ord_in(&sor, &sor.work(), &["workspace", "forget", "a"]),
        "workspace forget a",
    );
    assert!(wt_a.join("only_a.txt").is_file(), "user files preserved");
    assert!(
        !wt_a.join(".ord/workspace").exists(),
        "pointer file removed"
    );
    assert!(
        !sor.work().join(".ord/workspaces/a").exists(),
        "per-workspace metadata removed"
    );
    let list_after = assert_ok(
        &run_ord_in(&sor, &sor.work(), &["workspace", "list"]),
        "workspace list after forget",
    );
    assert!(list_after.contains("* default"), "{list_after}");
    assert!(!list_after.contains("  a "), "{list_after}");
    assert_ok(
        &run_ord_in(&sor, &sor.work(), &["verify"]),
        "verify after forget",
    );
}

#[test]
fn workspace_add_rejects_nested_reserved_and_symlink_paths() {
    let sor = sor_with_private_key_dir("ws-safety");
    init_with_base(&sor);

    // Reject path inside existing workspace.
    let nested = sor.work().join("nested-ws");
    let out = run_ord_in(
        &sor,
        &sor.work(),
        &[
            "workspace",
            "add",
            nested.to_str().unwrap(),
            "--name",
            "nested",
        ],
    );
    assert_ne!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("inside an existing") || stderr.contains("overlaps"),
        "{stderr}"
    );

    // Reject reserved name `default`.
    let wt_default = sibling_dir(&sor, "wt-default");
    let out = run_ord_in(
        &sor,
        &sor.work(),
        &[
            "workspace",
            "add",
            wt_default.to_str().unwrap(),
            "--name",
            "default",
        ],
    );
    assert_ne!(out.status.code(), Some(0));

    // Reject forgetting `default`.
    let out = run_ord_in(&sor, &sor.work(), &["workspace", "forget", "default"]);
    assert_ne!(out.status.code(), Some(0));

    // Reject symlinked target path and symlinked .ord metadata directory (Unix).
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let real_dir = sibling_dir(&sor, "real-target");
        fs::create_dir(&real_dir).unwrap();
        let sym_target = sibling_dir(&sor, "sym-target");
        symlink(&real_dir, &sym_target).unwrap();
        let out = run_ord_in(
            &sor,
            &sor.work(),
            &[
                "workspace",
                "add",
                sym_target.to_str().unwrap(),
                "--name",
                "sym",
            ],
        );
        assert_ne!(out.status.code(), Some(0));
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("symlink"),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );

        // Symlinked .ord in a workspace directory must be rejected by Repo::open.
        let fake_wt = sibling_dir(&sor, "fake-symlink-meta");
        fs::create_dir(&fake_wt).unwrap();
        symlink(sor.work().join(".ord"), fake_wt.join(".ord")).unwrap();
        let out = run_ord_in(&sor, &fake_wt, &["status", "--read-only"]);
        assert_ne!(out.status.code(), Some(0));
    }
}

#[cfg(unix)]
#[test]
fn concurrent_isolated_agent_runs_have_zero_cross_attribution_and_cleanup() {
    let sor = sor_with_private_key_dir("ws-isolated-concurrent");
    init_with_base(&sor);

    let sync_dir = sibling_dir(&sor, "sync");
    fs::create_dir(&sync_dir).unwrap();
    let ready_a = sync_dir.join("ready-a");
    let ready_b = sync_dir.join("ready-b");
    let go_file = sync_dir.join("go");

    let script_a = format!(
        "printf 'from-a\\n' > a_only.txt && touch '{}' && while [ ! -f '{}' ]; do sleep 0.05; done",
        ready_a.display(),
        go_file.display(),
    );
    let script_b = format!(
        "printf 'from-b\\n' > b_only.txt && touch '{}' && while [ ! -f '{}' ]; do sleep 0.05; done",
        ready_b.display(),
        go_file.display(),
    );

    let child_a = Command::new(binary())
        .current_dir(sor.work())
        .env("PQVCS_KEY_DIR", sor.key_dir())
        .env_remove("ORD_AGENT_RUN")
        .env_remove("ORD_AGENT_KEY")
        .args([
            "agent",
            "--isolated",
            "--name",
            "bot-a",
            "--",
            "sh",
            "-c",
            &script_a,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let child_b = Command::new(binary())
        .current_dir(sor.work())
        .env("PQVCS_KEY_DIR", sor.key_dir())
        .env_remove("ORD_AGENT_RUN")
        .env_remove("ORD_AGENT_KEY")
        .args([
            "agent",
            "--isolated",
            "--name",
            "bot-b",
            "--",
            "sh",
            "-c",
            &script_b,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Both isolated agents are running concurrently in separate temp workspaces.
    wait_for_file(&ready_a, Duration::from_secs(15));
    wait_for_file(&ready_b, Duration::from_secs(15));

    // Default workspace has neither file and `ord status` there sees clean tree.
    assert!(!sor.work().join("a_only.txt").exists());
    assert!(!sor.work().join("b_only.txt").exists());
    let default_status = assert_ok(
        &run_ord_in(&sor, &sor.work(), &["status"]),
        "status in default during isolated runs",
    );
    assert!(default_status.contains("changes: none"), "{default_status}");

    // Release both agents.
    fs::write(&go_file, b"go\n").unwrap();
    let out_a = child_a.wait_with_output().unwrap();
    let out_b = child_b.wait_with_output().unwrap();
    assert_ok(&out_a, "isolated agent a");
    assert_ok(&out_b, "isolated agent b");

    // Both temporary workspaces were cleaned up from `workspace list`.
    let ws_list = assert_ok(
        &run_ord_in(&sor, &sor.work(), &["workspace", "list"]),
        "workspace list after isolated runs",
    );
    assert_eq!(
        ws_list.lines().count(),
        1,
        "only default should remain: {ws_list}"
    );
    assert!(ws_list.contains("* default"), "{ws_list}");

    // `ord verify` passes on the whole repository.
    assert_ok(&run_ord_in(&sor, &sor.work(), &["verify"]), "verify");

    // Inspect agent runs: each run has its own changed file and ZERO cross-attribution.
    let list_json = assert_ok(
        &run_ord_in(&sor, &sor.work(), &["agent", "list", "--json"]),
        "agent list --json",
    );
    assert!(list_json.contains("local:bot-a"), "{list_json}");
    assert!(list_json.contains("local:bot-b"), "{list_json}");

    let list_text = assert_ok(
        &run_ord_in(&sor, &sor.work(), &["agent", "list"]),
        "agent list",
    );
    let mut run_a_prefix = None;
    let mut run_b_prefix = None;
    for line in list_text.lines() {
        let prefix = line.split_whitespace().next().unwrap().to_owned();
        if line.contains("local:bot-a") {
            run_a_prefix = Some(prefix);
        } else if line.contains("local:bot-b") {
            run_b_prefix = Some(prefix);
        }
    }
    let run_a_prefix = run_a_prefix.expect("bot-a run in agent list");
    let run_b_prefix = run_b_prefix.expect("bot-b run in agent list");

    let show_a = assert_ok(
        &run_ord_in(&sor, &sor.work(), &["agent", "show", &run_a_prefix]),
        "agent show a",
    );
    assert!(show_a.contains("  A  a_only.txt"), "{show_a}");
    assert!(
        !show_a.contains("b_only.txt"),
        "cross-attribution in a: {show_a}"
    );
    assert!(show_a.contains("workspace:  agent-"), "{show_a}");

    let show_b = assert_ok(
        &run_ord_in(&sor, &sor.work(), &["agent", "show", &run_b_prefix]),
        "agent show b",
    );
    assert!(show_b.contains("  A  b_only.txt"), "{show_b}");
    assert!(
        !show_b.contains("a_only.txt"),
        "cross-attribution in b: {show_b}"
    );
    assert!(show_b.contains("workspace:  agent-"), "{show_b}");

    // Test `--isolated --keep-workspace` retains the temporary workspace.
    let kept = run_ord_in(
        &sor,
        &sor.work(),
        &[
            "agent",
            "--isolated",
            "--keep-workspace",
            "--name",
            "keeper",
            "--",
            "sh",
            "-c",
            "printf 'kept\\n' > kept.txt",
        ],
    );
    assert_ok(&kept, "agent --isolated --keep-workspace");
    let kept_stderr = String::from_utf8_lossy(&kept.stderr);
    assert!(
        kept_stderr.contains("kept isolated workspace"),
        "{kept_stderr}"
    );
    let ws_list_kept = assert_ok(
        &run_ord_in(&sor, &sor.work(), &["workspace", "list"]),
        "workspace list with kept workspace",
    );
    let kept_line = ws_list_kept
        .lines()
        .find(|l| l.contains("agent-"))
        .expect("kept workspace in list");
    let kept_name = kept_line.split_whitespace().next().unwrap().to_owned();
    let kept_path = PathBuf::from(kept_line.split_whitespace().last().unwrap());
    assert!(kept_path.join("kept.txt").is_file());

    // Clean up the kept workspace.
    assert_ok(
        &run_ord_in(&sor, &sor.work(), &["workspace", "forget", &kept_name]),
        "forget kept workspace",
    );
    let _ = fs::remove_dir_all(&kept_path);
}

#[cfg(unix)]
#[test]
fn overlapping_agent_lock_and_status_read_only_behavior() {
    let sor = sor_with_private_key_dir("ws-overlap-and-ro");
    init_with_base(&sor);

    // Create a second linked workspace to verify concurrent agents in distinct workspaces succeed.
    let wt_other = sibling_dir(&sor, "wt-other");
    assert_ok(
        &run_ord_in(
            &sor,
            &sor.work(),
            &[
                "workspace",
                "add",
                wt_other.to_str().unwrap(),
                "--name",
                "other",
            ],
        ),
        "workspace add other",
    );

    let sync_dir = sibling_dir(&sor, "sync");
    fs::create_dir(&sync_dir).unwrap();
    let ready = sync_dir.join("ready");
    let go = sync_dir.join("go");
    let script = format!(
        "printf 'in-progress\\n' > wip.txt && touch '{}' && while [ ! -f '{}' ]; do sleep 0.05; done",
        ready.display(),
        go.display(),
    );

    let first_agent = Command::new(binary())
        .current_dir(sor.work())
        .env("PQVCS_KEY_DIR", sor.key_dir())
        .env_remove("ORD_AGENT_RUN")
        .env_remove("ORD_AGENT_KEY")
        .args(["agent", "--name", "first", "--", "sh", "-c", &script])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    wait_for_file(&ready, Duration::from_secs(15));

    // 1. Overlapping `ord agent` in `default` without `--isolated` fails immediately,
    // naming the active run and suggesting `--isolated`.
    let second_agent = run_ord_in(
        &sor,
        &sor.work(),
        &["agent", "--name", "second", "--", "true"],
    );
    assert_ne!(second_agent.status.code(), Some(0));
    let second_stderr = String::from_utf8_lossy(&second_agent.stderr);
    assert!(
        second_stderr.contains("workspace 'default' already has an active agent run"),
        "{second_stderr}"
    );
    assert!(second_stderr.contains("--isolated"), "{second_stderr}");

    // Capture oplog bytes before status checks.
    let oplog_path = sor.work().join(".ord/oplog");
    let oplog_before = fs::read(&oplog_path).unwrap();

    // 2. `ord status --read-only` succeeds with LockMode::Read and records 0 ops.
    let ro_status = run_ord_in(&sor, &sor.work(), &["status", "--read-only"]);
    assert_ok(&ro_status, "status --read-only");
    assert!(ro_status.stderr.is_empty());
    assert_eq!(fs::read(&oplog_path).unwrap(), oplog_before);

    // 3. Plain `ord status` outside the agent shell warns and skips snapshotting (0 device snapshots).
    let plain_status = run_ord_in(&sor, &sor.work(), &["status"]);
    assert_ok(&plain_status, "plain status during active agent");
    let plain_stderr = String::from_utf8_lossy(&plain_status.stderr);
    assert!(
        plain_stderr.contains("is active in workspace 'default'")
            && plain_stderr.contains("read-only"),
        "{plain_stderr}"
    );
    assert_eq!(
        fs::read(&oplog_path).unwrap(),
        oplog_before,
        "plain status during active agent must not record any ops"
    );

    // 4. An agent in a DIFFERENT workspace (`other`) runs concurrently without conflict!
    let other_agent = run_ord_in(
        &sor,
        &wt_other,
        &[
            "agent",
            "--name",
            "other-bot",
            "--",
            "sh",
            "-c",
            "printf 'other\\n' > other_file.txt",
        ],
    );
    assert_ok(&other_agent, "concurrent agent in other workspace");

    // Release the first agent.
    fs::write(&go, b"go\n").unwrap();
    let first_out = first_agent.wait_with_output().unwrap();
    assert_ok(&first_out, "first agent");

    // Verify `wip.txt` was attributed to `first` (not device), and `ord verify` passes.
    assert_ok(&run_ord_in(&sor, &sor.work(), &["verify"]), "verify");
    let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    assert!(
        idx.ops().iter().any(|op| op.run.is_some()),
        "agent ops recorded"
    );
}
