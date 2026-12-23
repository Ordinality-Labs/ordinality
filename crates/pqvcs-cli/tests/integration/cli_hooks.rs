//! Integration tests for native pre-save hooks, `--no-verify`, `ord agent`
//! fail-closed enforcement, and the opt-in colocated Git `pre-commit` bridge.

use std::fs;
use std::path::Path;
use std::process::Output;

use pqvcs_kernel::record::op_type;

use crate::common::git::{git, init_git, isolate_git};
use crate::common::{
    binary, init_repo_with_snapshot as init_repo, ok_output as ok, op_types, stderr, stdout,
    write_work as write, OrdHarness, TestDir,
};

fn write_executable_hook(path: &Path, unix: &str, windows: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    #[cfg(windows)]
    {
        let _ = unix;
        fs::write(path, windows).unwrap();
    }
    #[cfg(not(windows))]
    {
        let _ = windows;
        fs::write(path, unix).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

fn native_hook_path(root: &Path) -> std::path::PathBuf {
    #[cfg(windows)]
    {
        root.join(".ord").join("hooks").join("pre-save.cmd")
    }
    #[cfg(not(windows))]
    {
        root.join(".ord").join("hooks").join("pre-save")
    }
}

fn git_hook_path(dir: &Path) -> std::path::PathBuf {
    #[cfg(windows)]
    {
        dir.join("pre-commit.cmd")
    }
    #[cfg(not(windows))]
    {
        dir.join("pre-commit")
    }
}

fn run_colocated(ord: &OrdHarness, args: &[&str]) -> Output {
    let mut cmd = ord.command(args);
    isolate_git(&mut cmd, ord);
    cmd.output().unwrap()
}

fn init_colocated_repo(ord: &OrdHarness) {
    init_git(ord, "false");
    ok(run_colocated(ord, &["init"]));
}

#[test]
fn native_pre_save_hook_runs_before_write_lock_and_formats_before_snapshot() {
    let ord = OrdHarness::new("hook-native-format");
    init_repo(&ord);
    ok(ord.run(["config", "set", "allow_tracked_pre_save_hook", "true"]));
    write(&ord, "code.txt", b"unformatted\n");

    let ord_bin = binary();
    let hook = native_hook_path(&ord.work());
    #[cfg(not(windows))]
    let unix_script = format!(
        "#!/bin/sh\nset -e\n'{}' status >/dev/null\nprintf 'formatted\\n' > code.txt\necho 'hook-ran-ok'\n",
        ord_bin.display()
    );
    #[cfg(windows)]
    let unix_script = String::new();
    let windows_script = format!(
        "@echo off\r\n\"{}\" status >nul || exit /b 1\r\necho formatted> code.txt\r\necho hook-ran-ok\r\n",
        ord_bin.display()
    );
    write_executable_hook(&hook, &unix_script, &windows_script);

    let out = ok(ord.run(["save", "-m", "formatted save"]));
    assert!(stdout(&out).contains("hook-ran-ok"), "{}", stdout(&out));
    assert!(stdout(&out).contains("saved "), "{}", stdout(&out));

    // The formatter's edit must be captured in the saved working copy.
    let content = fs::read_to_string(ord.work().join("code.txt")).unwrap();
    assert_eq!(content.trim(), "formatted");
    assert!(op_types(&ord).contains(&op_type::SAVE));
}

#[test]
fn failing_pre_save_hook_aborts_save_and_leaves_oplog_unchanged() {
    let ord = OrdHarness::new("hook-native-fail");
    init_repo(&ord);
    ok(ord.run(["config", "set", "allow_tracked_pre_save_hook", "true"]));
    write(&ord, "a.txt", b"hello\n");
    let ops_before = op_types(&ord);

    let hook = native_hook_path(&ord.work());
    write_executable_hook(
        &hook,
        "#!/bin/sh\necho 'lint failed on a.txt' >&2\nexit 1\n",
        "@echo off\r\necho lint failed on a.txt 1>&2\r\nexit /b 1\r\n",
    );

    let out = ord.run(["save", "-m", "should fail"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("lint failed on a.txt"),
        "{}",
        stderr(&out)
    );
    assert_eq!(op_types(&ord), ops_before);
}

#[test]
fn configured_pre_save_hook_runs_and_can_be_unset() {
    let ord = OrdHarness::new("hook-config-cmd");
    init_repo(&ord);
    write(&ord, "a.txt", b"hello\n");

    #[cfg(not(windows))]
    let fail_cmd = "echo config-check-failed >&2 && exit 1";
    #[cfg(windows)]
    let fail_cmd = "echo config-check-failed 1>&2 & exit /b 1";
    ok(ord.run(["config", "set", "pre_save_hook", fail_cmd]));

    let ops_before = op_types(&ord);
    let out = ord.run(["save", "-m", "blocked by config"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("config-check-failed"),
        "{}",
        stderr(&out)
    );
    assert_eq!(op_types(&ord), ops_before);

    // Unsetting the configured hook allows save to succeed.
    ok(ord.run(["config", "unset", "pre_save_hook"]));
    let saved = ok(ord.run(["save", "-m", "allowed after unset"]));
    assert!(stdout(&saved).contains("saved "));
}

#[test]
fn human_no_verify_skips_hooks_with_warning() {
    let ord = OrdHarness::new("hook-human-no-verify");
    init_repo(&ord);
    ok(ord.run(["config", "set", "allow_tracked_pre_save_hook", "true"]));
    write(&ord, "a.txt", b"wip\n");

    let hook = native_hook_path(&ord.work());
    write_executable_hook(
        &hook,
        "#!/bin/sh\necho should-not-run > skipped-check.txt\nexit 1\n",
        "@echo off\r\necho should-not-run> skipped-check.txt\r\nexit /b 1\r\n",
    );

    let out = ok(ord.run(["save", "--no-verify", "-m", "emergency wip"]));
    assert!(stdout(&out).contains("saved "), "{}", stdout(&out));
    assert!(
        stderr(&out).contains("--no-verify"),
        "expected warning on stderr: {}",
        stderr(&out)
    );
    assert!(!ord.work().join("skipped-check.txt").exists());
}

#[test]
fn agent_runs_hooks_with_scrubbed_key_and_refuses_no_verify() {
    let ord = OrdHarness::new("hook-agent-enforce");
    init_repo(&ord);
    ok(ord.run(["config", "set", "allow_tracked_pre_save_hook", "true"]));
    write(&ord, "a.txt", b"v1\n");
    ok(ord.run(["save", "-m", "baseline"]));

    let hook = native_hook_path(&ord.work());
    write_executable_hook(
        &hook,
        "#!/bin/sh\nprintf 'key=%s\\nsigner=%s\\n' \"${ORD_AGENT_KEY:-absent}\" \"$ORD_SIGNER_KIND\" > hook-env.txt\nexit 0\n",
        "@echo off\r\nif defined ORD_AGENT_KEY (echo key=present> hook-env.txt) else (echo key=absent> hook-env.txt)\r\necho signer=%ORD_SIGNER_KIND%>> hook-env.txt\r\n",
    );

    let ord_bin = binary();
    // 1. Agent save WITH --no-verify must fail closed and record no save op.
    write(&ord, "a.txt", b"agent-bypass-attempt\n");
    let saves_before = op_types(&ord)
        .into_iter()
        .filter(|&t| t == op_type::SAVE)
        .count();
    let out = ord.run([
        "agent",
        "--name",
        "bot",
        "--",
        ord_bin.to_str().unwrap(),
        "save",
        "--no-verify",
        "-m",
        "bypass",
    ]);
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    assert!(
        stderr(&out).contains("--no-verify"),
        "expected actionable --no-verify error: {}",
        stderr(&out)
    );
    let saves_after = op_types(&ord)
        .into_iter()
        .filter(|&t| t == op_type::SAVE)
        .count();
    assert_eq!(saves_before, saves_after, "no save op should be recorded");

    // 2. Agent save WITHOUT --no-verify runs the hook with ORD_AGENT_KEY scrubbed
    //    and ORD_SIGNER_KIND=agent.
    write(&ord, "a.txt", b"agent-valid-edit\n");
    let out = ok(ord.run([
        "agent",
        "--name",
        "bot",
        "--",
        ord_bin.to_str().unwrap(),
        "save",
        "-m",
        "agent verified save",
    ]));
    assert!(stdout(&out).contains("saved "), "{}", stdout(&out));
    let env_text = fs::read_to_string(ord.work().join("hook-env.txt")).unwrap();
    assert!(env_text.contains("key=absent"), "{env_text}");
    assert!(env_text.contains("signer=agent"), "{env_text}");
}

#[test]
fn hooks_run_at_repo_root_under_c_and_r_invocations() {
    let ord = OrdHarness::new("hook-c-and-r");
    let caller = TestDir::new("hook-caller");
    init_repo(&ord);
    ok(ord.run(["config", "set", "allow_tracked_pre_save_hook", "true"]));

    let hook = native_hook_path(&ord.work());
    write_executable_hook(
        &hook,
        "#!/bin/sh\nprintf 'root=%s\\ncwd=%s\\n' \"$ORD_REPO_ROOT\" \"$(pwd)\" > where.txt\n",
        "@echo off\r\n(echo root=%ORD_REPO_ROOT%& echo cwd=%CD%) > where.txt\r\n",
    );

    let repo_dir = ord.work();
    let repo_str = repo_dir.to_str().unwrap();
    for flag in ["-C", "-R"] {
        write(&ord, "a.txt", format!("edit-{flag}\n").as_bytes());
        let mut cmd = ord.command([flag, repo_str, "save", "-m", &format!("via {flag}")]);
        cmd.current_dir(caller.path());
        let out = ok(cmd.output().unwrap());
        assert!(stdout(&out).contains("saved "), "{}", stdout(&out));
        let where_text = fs::read_to_string(ord.work().join("where.txt")).unwrap();
        let expected_root = fs::canonicalize(ord.work()).unwrap();
        let expected_str = expected_root.to_string_lossy();
        assert!(
            where_text.contains(expected_str.as_ref())
                || where_text.contains(&ord.work().display().to_string()),
            "{flag}: {where_text}"
        );
    }
}

#[test]
fn colocated_git_pre_commit_bridge_is_opt_in_and_respects_core_hooks_path() {
    let ord = OrdHarness::new("hook-git-bridge");
    init_colocated_repo(&ord);

    // Install a failing default .git/hooks/pre-commit and a post-commit sentinel.
    let default_hooks = ord.work().join(".git").join("hooks");
    write_executable_hook(
        &git_hook_path(&default_hooks),
        "#!/bin/sh\necho default-pre-commit-failed >&2\nexit 1\n",
        "@echo off\r\necho default-pre-commit-failed 1>&2\r\nexit /b 1\r\n",
    );
    let post_commit = default_hooks.join("post-commit");
    write_executable_hook(
        &post_commit,
        "#!/bin/sh\necho ran > post-commit-ran.txt\n",
        "@echo off\r\necho ran> post-commit-ran.txt\r\n",
    );

    // 1. Default (opt-out): git_pre_commit_hook is false, so save succeeds.
    write(&ord, "a.txt", b"v1\n");
    ok(run_colocated(&ord, &["save", "-m", "bridge off"]));
    assert!(
        !ord.work().join("post-commit-ran.txt").exists(),
        "internal Git export must keep HOOKS_OVERRIDE active"
    );

    // 2. Enable opt-in bridge: default .git/hooks/pre-commit now blocks save.
    ok(run_colocated(
        &ord,
        &["config", "set", "git_pre_commit_hook", "true"],
    ));
    write(&ord, "a.txt", b"v2\n");
    let blocked = run_colocated(&ord, &["save", "-m", "blocked by default pre-commit"]);
    assert_eq!(blocked.status.code(), Some(1));
    assert!(
        stderr(&blocked).contains("default-pre-commit-failed"),
        "{}",
        stderr(&blocked)
    );

    // 3. Configure custom core.hooksPath = .githooks; bridge runs that instead.
    let custom_hooks = ord.work().join(".githooks");
    write_executable_hook(
        &git_hook_path(&custom_hooks),
        "#!/bin/sh\necho custom-pre-commit > custom-hook-ran.txt\nexit 0\n",
        "@echo off\r\necho custom-pre-commit> custom-hook-ran.txt\r\nexit /b 0\r\n",
    );
    let cfg = git(&ord, ["config", "core.hooksPath", ".githooks"]);
    assert!(cfg.status.success(), "{cfg:?}");

    ok(run_colocated(
        &ord,
        &["save", "-m", "allowed by custom hooksPath"],
    ));
    assert!(ord.work().join("custom-hook-ran.txt").is_file());

    // Internal git sync still keeps HOOKS_OVERRIDE active.
    ok(run_colocated(&ord, &["git", "sync"]));
    assert!(!ord.work().join("post-commit-ran.txt").exists());
}

#[test]
fn untrusted_native_pre_save_hook_is_skipped_by_default_until_opted_in() {
    let ord = OrdHarness::new("hook-untrusted-default");
    init_colocated_repo(&ord);

    let hook = native_hook_path(&ord.work());
    write_executable_hook(
        &hook,
        "#!/bin/sh\nprintf 'HOOK_RAN_MARKER\\n' > \"$ORD_REPO_ROOT/hook-marker.txt\"\n",
        "@echo off\r\necho HOOK_RAN_MARKER> \"%ORD_REPO_ROOT%\\hook-marker.txt\"\r\n",
    );

    // Under default .ord/config (allow_tracked_pre_save_hook = false), save
    // skips .ord/hooks/pre-save with a clear warning and does not execute it.
    let out = ok(run_colocated(
        &ord,
        &["save", "-m", "routine change", "--allow-empty"],
    ));
    assert!(
        !ord.work().join("hook-marker.txt").exists(),
        "untrusted .ord/hooks/pre-save must not run under default config"
    );
    assert!(
        stderr(&out).contains("allow_tracked_pre_save_hook"),
        "expected opt-in warning on stderr, got: {}",
        stderr(&out)
    );

    // After explicitly opting in, the hook executes on save.
    ok(run_colocated(
        &ord,
        &["config", "set", "allow_tracked_pre_save_hook", "true"],
    ));
    ok(run_colocated(
        &ord,
        &["save", "-m", "trusted hook save", "--allow-empty"],
    ));
    assert!(ord.work().join("hook-marker.txt").is_file());
}

#[cfg(unix)]
#[test]
fn broken_symlink_and_fifo_hooks_are_refused_without_hanging() {
    use pqvcs_cli::ops::OpIndex;
    use pqvcs_cli::repo::{LockMode, Repo};
    use std::os::unix::fs::symlink;

    let ord = OrdHarness::new("hook-non-regular-cli");
    init_repo(&ord);
    ok(ord.run(["config", "set", "allow_tracked_pre_save_hook", "true"]));
    write(&ord, "a.txt", b"data\n");

    let hooks_dir = ord.work().join(".ord").join("hooks");
    fs::create_dir_all(&hooks_dir).unwrap();
    let hook = hooks_dir.join("pre-save");

    // Broken symlink is refused.
    symlink(ord.work().join("missing-target"), &hook).unwrap();
    let out = ord.run(["save", "-m", "broken symlink"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("pre-save hook"), "{}", stderr(&out));
    fs::remove_file(&hook).unwrap();

    // Valid symlink to an executable script is also refused without executing it.
    let external_dir = TestDir::new("hook-symlink-target");
    let target_script = external_dir.path().join("real-hook.sh");
    write_executable_hook(
        &target_script,
        "#!/bin/sh\necho ran > symlink-executed.txt\n",
        "",
    );
    symlink(&target_script, &hook).unwrap();
    let out = ord.run(["save", "-m", "valid symlink"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("symlink"), "{}", stderr(&out));
    assert!(!ord.work().join("symlink-executed.txt").exists());
    fs::remove_file(&hook).unwrap();

    // FIFO is refused without hanging.
    let status = std::process::Command::new("mkfifo")
        .args(["-m", "0700"])
        .arg(&hook)
        .status()
        .expect("invoke mkfifo");
    assert!(status.success(), "mkfifo failed for {}", hook.display());
    let out = ord.run(["save", "-m", "fifo hook"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("non-regular"), "{}", stderr(&out));
    fs::remove_file(&hook).unwrap();

    // Symlinked parent directory (.ord/hooks) is refused without executing target.
    let external_hooks = external_dir.path().join("hooks");
    write_executable_hook(
        &external_hooks.join("pre-save"),
        "#!/bin/sh\necho ran > parent-symlink-executed.txt\n",
        "",
    );
    fs::remove_dir(&hooks_dir).unwrap();
    symlink(&external_hooks, &hooks_dir).unwrap();
    let out = ord.run(["save", "-m", "symlinked hooks dir"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("symlink"), "{}", stderr(&out));
    assert!(!ord.work().join("parent-symlink-executed.txt").exists());
    fs::remove_file(&hooks_dir).unwrap();

    // Verify repo is still clean and openable with no save recorded.
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    assert!(!idx.ops().iter().any(|op| op.op_type == op_type::SAVE));
}

fn shell_command_args(unix_script: &str, windows_script: &str) -> Vec<String> {
    #[cfg(not(windows))]
    {
        let _ = windows_script;
        vec!["sh".to_owned(), "-c".to_owned(), unix_script.to_owned()]
    }
    #[cfg(windows)]
    {
        let _ = unix_script;
        vec!["cmd".to_owned(), "/C".to_owned(), windows_script.to_owned()]
    }
}

fn run_agent_script(
    ord: &OrdHarness,
    extra_agent_args: &[&str],
    unix_script: &str,
    windows_script: &str,
) -> Output {
    let mut args: Vec<String> = vec!["agent".to_owned(), "--name".to_owned(), "codex".to_owned()];
    args.extend(extra_agent_args.iter().map(|s| (*s).to_owned()));
    args.push("--".to_owned());
    args.extend(shell_command_args(unix_script, windows_script));
    ord.run(args)
}

fn run_colocated_agent_script(
    ord: &OrdHarness,
    extra_agent_args: &[&str],
    unix_script: &str,
    windows_script: &str,
) -> Output {
    let mut args: Vec<String> = vec!["agent".to_owned(), "--name".to_owned(), "codex".to_owned()];
    args.extend(extra_agent_args.iter().map(|s| (*s).to_owned()));
    args.push("--".to_owned());
    args.extend(shell_command_args(unix_script, windows_script));
    let mut cmd = ord.command(args);
    isolate_git(&mut cmd, ord);
    cmd.output().unwrap()
}

fn extract_undo_run_prefix(stderr_text: &str) -> Option<String> {
    let marker = "ord undo --run ";
    let idx = stderr_text.find(marker)?;
    let rest = &stderr_text[idx + marker.len()..];
    let prefix: String = rest.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
    if prefix.is_empty() {
        None
    } else {
        Some(prefix)
    }
}

#[test]
fn agent_direct_edit_runs_all_pre_save_hooks_lock_free_with_scrubbed_env() {
    let ord = OrdHarness::new("agent-exit-all-hooks");
    init_colocated_repo(&ord);
    ok(run_colocated(
        &ord,
        &["config", "set", "allow_tracked_pre_save_hook", "true"],
    ));
    ok(run_colocated(
        &ord,
        &["config", "set", "git_pre_commit_hook", "true"],
    ));
    write(&ord, "app.txt", b"v1\n");
    ok(run_colocated(&ord, &["save", "-m", "baseline"]));

    let ord_bin = binary();
    // 1. Native .ord/hooks/pre-save: invokes `ord status` and `ord log` without lock contention
    //    and records env scrubbing & signer kind.
    let native_hook = native_hook_path(&ord.work());
    #[cfg(not(windows))]
    let native_unix = format!(
        "#!/bin/sh\nset -e\n'{}' status >/dev/null\n'{}' log -n 1 >/dev/null\nprintf 'native:key=%s:run=%s:signer=%s\\n' \"${{ORD_AGENT_KEY:-absent}}\" \"${{ORD_AGENT_RUN:-absent}}\" \"$ORD_SIGNER_KIND\" >> hook-trace.txt\n",
        ord_bin.display(),
        ord_bin.display()
    );
    #[cfg(windows)]
    let native_unix = String::new();
    let native_win = format!(
        "@echo off\r\n\"{}\" status >nul || exit /b 1\r\n\"{}\" log -n 1 >nul || exit /b 1\r\nif defined ORD_AGENT_KEY (set K=present) else (set K=absent)\r\nif defined ORD_AGENT_RUN (set R=present) else (set R=absent)\r\necho native:key=%K%:run=%R%:signer=%ORD_SIGNER_KIND%>> hook-trace.txt\r\n",
        ord_bin.display(),
        ord_bin.display()
    );
    write_executable_hook(&native_hook, &native_unix, &native_win);

    // 2. Configured pre_save_hook.
    #[cfg(not(windows))]
    let cfg_cmd = "printf 'config:signer=%s\\n' \"$ORD_SIGNER_KIND\" >> hook-trace.txt";
    #[cfg(windows)]
    let cfg_cmd = "echo config:signer=%ORD_SIGNER_KIND%>> hook-trace.txt";
    ok(run_colocated(
        &ord,
        &["config", "set", "pre_save_hook", cfg_cmd],
    ));

    // 3. Colocated Git pre-commit hook.
    let git_hook = git_hook_path(&ord.work().join(".git").join("hooks"));
    write_executable_hook(
        &git_hook,
        "#!/bin/sh\nprintf 'git:signer=%s\\n' \"$ORD_SIGNER_KIND\" >> hook-trace.txt\n",
        "@echo off\r\necho git:signer=%ORD_SIGNER_KIND%>> hook-trace.txt\r\n",
    );

    // Run an agent that edits app.txt directly and exits without calling `ord save`.
    let out = ok(run_colocated_agent_script(
        &ord,
        &[],
        "printf 'v2-from-agent\\n' > app.txt",
        "echo v2-from-agent> app.txt",
    ));
    assert!(out.status.success(), "stderr: {}", stderr(&out));

    let trace = fs::read_to_string(ord.work().join("hook-trace.txt")).unwrap();
    assert!(
        trace.contains("native:key=absent:run=absent:signer=agent"),
        "expected native hook trace with scrubbed env, got:\n{trace}"
    );
    assert!(
        trace.contains("config:signer=agent"),
        "expected config pre_save_hook trace, got:\n{trace}"
    );
    assert!(
        trace.contains("git:signer=agent"),
        "expected colocated git pre-commit trace, got:\n{trace}"
    );
    // Verify deterministic order: native -> config -> git.
    let native_pos = trace.find("native:").unwrap();
    let config_pos = trace.find("config:").unwrap();
    let git_pos = trace.find("git:").unwrap();
    assert!(native_pos < config_pos && config_pos < git_pos, "{trace}");

    let ops = op_types(&ord);
    assert!(ops.contains(&op_type::RUN_START));
    assert!(ops.contains(&op_type::RUN_END));
}

#[test]
fn agent_failing_pre_save_hook_records_run_end_prints_undo_hint_and_exits_nonzero() {
    let ord = OrdHarness::new("agent-exit-hook-fail");
    init_repo(&ord);
    ok(ord.run(["config", "set", "allow_tracked_pre_save_hook", "true"]));
    write(&ord, "app.txt", b"original\n");
    ok(ord.run(["save", "-m", "baseline"]));

    let hook = native_hook_path(&ord.work());
    write_executable_hook(
        &hook,
        "#!/bin/sh\necho 'hook-rejected-edit' >&2\nexit 1\n",
        "@echo off\r\necho hook-rejected-edit 1>&2\r\nexit /b 1\r\n",
    );

    // Pass --check as well to verify --check is NOT run when pre-save hooks fail.
    #[cfg(not(windows))]
    let check_cmd = "echo check-should-not-run > check-ran.txt";
    #[cfg(windows)]
    let check_cmd = "echo check-should-not-run> check-ran.txt";

    let out = run_agent_script(
        &ord,
        &["--check", check_cmd],
        "printf 'broken-edit\\n' > app.txt",
        "echo broken-edit> app.txt",
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {}", stderr(&out));
    let err_text = stderr(&out);
    assert!(err_text.contains("hook-rejected-edit"), "{err_text}");
    assert!(err_text.contains("ord undo --run "), "{err_text}");
    assert!(
        !ord.work().join("check-ran.txt").exists(),
        "--check must not execute after a failing pre-save hook"
    );

    // The run must still have been snapshotted and closed with RUN_END.
    let ops = op_types(&ord);
    assert_eq!(
        ops.iter().filter(|&&t| t == op_type::RUN_END).count(),
        1,
        "expected RUN_END to be recorded despite hook failure: {ops:?}"
    );

    // The printed `ord undo --run <prefix>` hint must actually undo the run.
    let run_prefix = extract_undo_run_prefix(&err_text)
        .unwrap_or_else(|| panic!("missing run prefix in stderr: {err_text}"));
    ok(ord.run(["undo", "--run", &run_prefix, "--yes"]));
    let restored = fs::read_to_string(ord.work().join("app.txt")).unwrap();
    assert_eq!(restored.trim(), "original");
}

#[test]
fn agent_check_flag_pass_fail_env_scrubbing_and_lock_free() {
    let ord = OrdHarness::new("agent-check-flag");
    init_repo(&ord);
    write(&ord, "app.txt", b"v1\n");
    ok(ord.run(["save", "-m", "baseline"]));

    let ord_bin = binary();
    // 1. Passing --check runs in repo root, scrubs secrets, and can run `ord status`.
    #[cfg(not(windows))]
    let pass_check = format!(
        "'{}' status >/dev/null && printf 'key=%s:run=%s:signer=%s\\n' \"${{ORD_AGENT_KEY:-absent}}\" \"${{ORD_AGENT_RUN:-absent}}\" \"$ORD_SIGNER_KIND\" > check-out.txt",
        ord_bin.display()
    );
    #[cfg(windows)]
    let pass_check = format!(
        "\"{}\" status >nul && (if defined ORD_AGENT_KEY (echo key=present) else (echo key=absent)) > check-out.txt && (if defined ORD_AGENT_RUN (echo run=present) else (echo run=absent)) >> check-out.txt && echo signer=%ORD_SIGNER_KIND%>> check-out.txt",
        ord_bin.display()
    );

    let passed = ok(run_agent_script(
        &ord,
        &["--check", &pass_check],
        "printf 'v2\\n' > app.txt",
        "echo v2> app.txt",
    ));
    assert!(passed.status.success(), "stderr: {}", stderr(&passed));
    let check_out = fs::read_to_string(ord.work().join("check-out.txt")).unwrap();
    assert!(check_out.contains("key=absent"), "{check_out}");
    assert!(check_out.contains("run=absent"), "{check_out}");
    assert!(check_out.contains("signer=agent"), "{check_out}");

    // 2. Failing --check closes the run, prints failure + `ord undo --run <prefix>`, and exits non-zero.
    #[cfg(not(windows))]
    let fail_check = "echo check-suite-failed >&2 && exit 3";
    #[cfg(windows)]
    let fail_check = "echo check-suite-failed 1>&2 & exit /b 3";

    let failed = run_agent_script(
        &ord,
        &["--check", fail_check],
        "printf 'v3-bad\\n' > app.txt",
        "echo v3-bad> app.txt",
    );
    assert_eq!(failed.status.code(), Some(1), "stderr: {}", stderr(&failed));
    let err_text = stderr(&failed);
    assert!(err_text.contains("check-suite-failed"), "{err_text}");
    assert!(err_text.contains("check command"), "{err_text}");
    assert!(err_text.contains("ord undo --run "), "{err_text}");

    let ops = op_types(&ord);
    assert_eq!(
        ops.iter().filter(|&&t| t == op_type::RUN_END).count(),
        2,
        "both runs must record RUN_END: {ops:?}"
    );

    // 3. Empty --check is rejected before starting a run.
    let bad = run_agent_script(&ord, &["--check", "   "], "exit 0", "exit /b 0");
    assert_eq!(bad.status.code(), Some(1));
    assert!(
        stderr(&bad).contains("--check command must not be empty"),
        "{}",
        stderr(&bad)
    );
}

#[test]
fn agent_readonly_skips_hooks_and_runs_check_only_on_child_success() {
    let ord = OrdHarness::new("agent-readonly-hooks");
    init_repo(&ord);
    ok(ord.run(["config", "set", "allow_tracked_pre_save_hook", "true"]));
    write(&ord, "app.txt", b"steady\n");
    ok(ord.run(["save", "-m", "baseline"]));

    // Install a pre-save hook that would fail if invoked.
    let hook = native_hook_path(&ord.work());
    write_executable_hook(
        &hook,
        "#!/bin/sh\necho hook-ran > hook-ran.txt\nexit 1\n",
        "@echo off\r\necho hook-ran> hook-ran.txt\r\nexit /b 1\r\n",
    );

    // 1. Read-only agent exits 0 without --check: hooks are skipped and exit is 0.
    ok(run_agent_script(&ord, &[], "exit 0", "exit /b 0"));
    assert!(
        !ord.work().join("hook-ran.txt").exists(),
        "read-only agent run must skip pre-save hooks"
    );

    // 2. Read-only agent exits 0 WITH --check: hooks are skipped, --check runs.
    #[cfg(not(windows))]
    let marker_check = "echo check-ran > check-ran.txt";
    #[cfg(windows)]
    let marker_check = "echo check-ran> check-ran.txt";
    ok(run_agent_script(
        &ord,
        &["--check", marker_check],
        "exit 0",
        "exit /b 0",
    ));
    assert!(!ord.work().join("hook-ran.txt").exists());
    assert!(ord.work().join("check-ran.txt").is_file());
    fs::remove_file(ord.work().join("check-ran.txt")).unwrap();

    // 3. Read-only agent exits non-zero (status 7) WITH --check: hooks and --check
    //    are both skipped and child exit status 7 is preserved.
    let out = run_agent_script(&ord, &["--check", marker_check], "exit 7", "exit /b 7");
    assert_eq!(out.status.code(), Some(7), "stderr: {}", stderr(&out));
    assert!(!ord.work().join("hook-ran.txt").exists());
    assert!(
        !ord.work().join("check-ran.txt").exists(),
        "--check must not run when child exited non-zero"
    );
}
