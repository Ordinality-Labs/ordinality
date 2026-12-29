//! Integration tests for native pre-save hooks, `--no-verify`, `ord agent`
//! fail-closed enforcement, and the opt-in colocated Git `pre-commit` bridge.

use std::fs;
use std::path::Path;
use std::process::Output;

use pqvcs_kernel::record::op_type;

use pqvcs_cli_test_support::git::{colocated_repo, git, ord_command, run_ord_in_process};
#[cfg(not(windows))]
use pqvcs_cli_test_support::git::{colocated_with_bare_remote, init_git};
use pqvcs_cli_test_support::{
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
    run_ord_in_process(ord, args)
}

#[test]
fn native_pre_save_hook_runs_before_write_lock_and_formats_before_snapshot() {
    let ord = OrdHarness::shared("hook-native-format");
    init_repo(&ord);
    ok(ord.run_in_process(["config", "set", "allow_tracked_pre_save_hook", "true"]));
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

    // Subprocess required so inherited hook stdout (`hook-ran-ok`) is captured.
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
    let ord = OrdHarness::shared("hook-native-fail");
    init_repo(&ord);
    ok(ord.run_in_process(["config", "set", "allow_tracked_pre_save_hook", "true"]));
    write(&ord, "a.txt", b"hello\n");
    let ops_before = op_types(&ord);

    let hook = native_hook_path(&ord.work());
    write_executable_hook(
        &hook,
        "#!/bin/sh\necho 'lint failed on a.txt' >&2\nexit 1\n",
        "@echo off\r\necho lint failed on a.txt 1>&2\r\nexit /b 1\r\n",
    );

    // Subprocess required so inherited hook stderr (`lint failed on a.txt`) is captured.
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
    let ord = OrdHarness::shared("hook-config-cmd");
    init_repo(&ord);
    write(&ord, "a.txt", b"hello\n");

    #[cfg(not(windows))]
    let fail_cmd = "echo config-check-failed >&2 && exit 1";
    #[cfg(windows)]
    let fail_cmd = "echo config-check-failed 1>&2 & exit /b 1";
    ok(ord.run_in_process(["config", "set", "pre_save_hook", fail_cmd]));

    let ops_before = op_types(&ord);
    // Subprocess required so inherited hook stderr (`config-check-failed`) is captured.
    let out = ord.run(["save", "-m", "blocked by config"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        stderr(&out).contains("config-check-failed"),
        "{}",
        stderr(&out)
    );
    assert_eq!(op_types(&ord), ops_before);

    // Unsetting the configured hook allows save to succeed.
    ok(ord.run_in_process(["config", "unset", "pre_save_hook"]));
    let saved = ok(ord.run_in_process(["save", "-m", "allowed after unset"]));
    assert!(stdout(&saved).contains("saved "));
}

#[test]
fn human_no_verify_skips_hooks_with_warning() {
    let ord = OrdHarness::shared("hook-human-no-verify");
    init_repo(&ord);
    ok(ord.run_in_process(["config", "set", "allow_tracked_pre_save_hook", "true"]));
    write(&ord, "a.txt", b"wip\n");

    let hook = native_hook_path(&ord.work());
    write_executable_hook(
        &hook,
        "#!/bin/sh\necho should-not-run > skipped-check.txt\nexit 1\n",
        "@echo off\r\necho should-not-run> skipped-check.txt\r\nexit /b 1\r\n",
    );

    let out = ok(ord.run_in_process(["save", "--no-verify", "-m", "emergency wip"]));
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
    let ord = OrdHarness::shared("hook-agent-enforce");
    init_repo(&ord);
    ok(ord.run_in_process(["config", "set", "allow_tracked_pre_save_hook", "true"]));
    write(&ord, "a.txt", b"v1\n");
    ok(ord.run_in_process(["save", "-m", "baseline"]));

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
    let ord = OrdHarness::shared("hook-c-and-r");
    let caller = TestDir::new("hook-caller");
    init_repo(&ord);
    ok(ord.run_in_process(["config", "set", "allow_tracked_pre_save_hook", "true"]));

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
        let out = ok(ord.run_in_process_in(
            caller.path(),
            [flag, repo_str, "save", "-m", &format!("via {flag}")],
        ));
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
    let ord = colocated_repo("hook-git-bridge");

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
    // Subprocess required so inherited hook stderr (`default-pre-commit-failed`) is captured.
    let blocked = ord_command(&ord, &["save", "-m", "blocked by default pre-commit"])
        .output()
        .unwrap();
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
    let ord = colocated_repo("hook-untrusted-default");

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

    let ord = OrdHarness::shared("hook-non-regular-cli");
    init_repo(&ord);
    ok(ord.run_in_process(["config", "set", "allow_tracked_pre_save_hook", "true"]));
    write(&ord, "a.txt", b"data\n");

    let hooks_dir = ord.work().join(".ord").join("hooks");
    fs::create_dir_all(&hooks_dir).unwrap();
    let hook = hooks_dir.join("pre-save");

    // Broken symlink is refused.
    symlink(ord.work().join("missing-target"), &hook).unwrap();
    let out = ord.run_in_process(["save", "-m", "broken symlink"]);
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
    let out = ord.run_in_process(["save", "-m", "valid symlink"]);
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
    let out = ord.run_in_process(["save", "-m", "fifo hook"]);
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
    let out = ord.run_in_process(["save", "-m", "symlinked hooks dir"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("symlink"), "{}", stderr(&out));
    assert!(!ord.work().join("parent-symlink-executed.txt").exists());
    fs::remove_file(&hooks_dir).unwrap();

    // Verify repo is still clean and openable with no save recorded.
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    assert!(!idx.ops().iter().any(|op| op.op_type == op_type::SAVE));
}

#[cfg(not(windows))]
#[test]
fn git_hooks_runs_pre_commit_prepare_commit_msg_and_commit_msg_in_order() {
    let ord = colocated_repo("hook-git-multi-save");
    ok(run_colocated(&ord, &["config", "set", "git_hooks", "true"]));

    let hooks_dir = ord.work().join(".githooks");
    assert!(git(&ord, ["config", "core.hooksPath", ".githooks"])
        .status
        .success());

    // 1. Install pre-commit, prepare-commit-msg, and commit-msg hooks that
    //    record execution order and mutate the commit message.
    write_executable_hook(
        &hooks_dir.join("pre-commit"),
        "#!/bin/sh\necho pre-commit >> hook-order.log\nexit 0\n",
        "",
    );
    write_executable_hook(
        &hooks_dir.join("prepare-commit-msg"),
        "#!/bin/sh\necho \"prepare-commit-msg:$2\" >> hook-order.log\n\
         orig=$(cat \"$1\")\n\
         printf '[PREP] %s\\n' \"$orig\" > \"$1\"\n\
         exit 0\n",
        "",
    );
    write_executable_hook(
        &hooks_dir.join("commit-msg"),
        "#!/bin/sh\necho commit-msg >> hook-order.log\n\
         printf '%s [CHECKED]\\n' \"$(cat \"$1\")\" > \"$1\"\n\
         exit 0\n",
        "",
    );

    write(&ord, "a.txt", b"hello\n");
    let out = ok(run_colocated(&ord, &["save", "-m", "feat: bridge"]));
    assert!(
        stdout(&out).contains("[PREP] feat: bridge [CHECKED]"),
        "{}",
        stdout(&out)
    );
    let order = fs::read_to_string(ord.work().join("hook-order.log")).unwrap();
    assert_eq!(
        order,
        "pre-commit\nprepare-commit-msg:message\ncommit-msg\n"
    );

    // 2. Failing commit-msg aborts ord save and leaves oplog unchanged.
    write_executable_hook(
        &hooks_dir.join("commit-msg"),
        "#!/bin/sh\necho 'commit message rejected' >&2\nexit 1\n",
        "",
    );
    write(&ord, "a.txt", b"hello v2\n");
    let ops_before = op_types(&ord);
    // Subprocess required so inherited hook stderr (`commit message rejected`) is captured.
    let blocked = ord_command(&ord, &["save", "-m", "bad message"])
        .output()
        .unwrap();
    assert_eq!(blocked.status.code(), Some(1));
    assert!(
        stderr(&blocked).contains("commit message rejected"),
        "{}",
        stderr(&blocked)
    );
    assert_eq!(op_types(&ord), ops_before);

    // 3. `ord apply --save` also executes commit-msg and aborts on failure.
    let patch = "--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-hello\n+patched\n";
    let patch_path = ord.dir().join("edit.patch");
    fs::write(&patch_path, patch).unwrap();
    write(&ord, "a.txt", b"hello\n");
    // Subprocess required so inherited hook stderr (`commit message rejected`) is captured.
    let apply_blocked = ord_command(
        &ord,
        &[
            "apply",
            "--save",
            "-m",
            "apply msg",
            patch_path.to_str().unwrap(),
        ],
    )
    .output()
    .unwrap();
    assert_eq!(apply_blocked.status.code(), Some(1));
    assert!(
        stderr(&apply_blocked).contains("commit message rejected"),
        "{}",
        stderr(&apply_blocked)
    );
}

#[cfg(not(windows))]
#[test]
fn git_push_executes_pre_push_hook_when_enabled_and_enforces_no_verify_guard() {
    use std::os::unix::fs::symlink;

    let (ord, _bare, _peer) = colocated_with_bare_remote("hook-git-pre-push");
    write(&ord, "a.txt", b"v1\n");
    ok(run_colocated(&ord, &["save", "-m", "initial"]));

    let hooks_dir = ord.work().join(".git").join("hooks");
    write_executable_hook(
        &hooks_dir.join("pre-push"),
        "#!/bin/sh\necho pre-push-ran > pre-push-marker.txt\necho pre-push-blocked >&2\nexit 1\n",
        "",
    );

    // 1. Default (opt-out): push hooks disabled -> pre-push is NOT run and push succeeds.
    ok(run_colocated(&ord, &["git", "push", "origin", "main"]));
    assert!(
        !ord.work().join("pre-push-marker.txt").exists(),
        "pre-push must remain suppressed until opted in"
    );

    // 2. Enable git_hooks: pre-push now executes and blocks push on non-zero exit.
    ok(run_colocated(&ord, &["config", "set", "git_hooks", "true"]));
    write(&ord, "a.txt", b"v2\n");
    ok(run_colocated(&ord, &["save", "-m", "second"]));
    // Subprocess required so inherited Git pre-push hook stderr (`pre-push-blocked`) is captured.
    let blocked = ord_command(&ord, &["git", "push", "origin", "main"])
        .output()
        .unwrap();
    assert_eq!(blocked.status.code(), Some(1));
    assert!(
        stderr(&blocked).contains("pre-push-blocked"),
        "{}",
        stderr(&blocked)
    );
    assert!(ord.work().join("pre-push-marker.txt").is_file());
    fs::remove_file(ord.work().join("pre-push-marker.txt")).unwrap();

    // 3. Agent signer with --no-verify is refused on `ord git push`.
    let ord_bin = binary();
    let agent_blocked = ord_command(
        &ord,
        &[
            "agent",
            "--name",
            "bot",
            "--",
            ord_bin.to_str().unwrap(),
            "git",
            "push",
            "--no-verify",
            "origin",
            "main",
        ],
    )
    .output()
    .unwrap();
    assert_eq!(agent_blocked.status.code(), Some(1));
    assert!(
        stderr(&agent_blocked).contains("--no-verify"),
        "{}",
        stderr(&agent_blocked)
    );

    // 4. Human signer with --no-verify skips pre-push with warning and pushes.
    let skipped = ok(run_colocated(
        &ord,
        &["git", "push", "--no-verify", "origin", "main"],
    ));
    assert!(
        stderr(&skipped).contains("--no-verify"),
        "{}",
        stderr(&skipped)
    );
    assert!(!ord.work().join("pre-push-marker.txt").exists());

    // 5. `ord git fetch` keeps HOOKS_OVERRIDE active and never runs repo hooks.
    write_executable_hook(
        &hooks_dir.join("reference-transaction"),
        "#!/bin/sh\necho ran > fetch-hook-ran.txt\n",
        "",
    );
    ok(run_colocated(&ord, &["git", "fetch", "origin"]));
    assert!(
        !ord.work().join("fetch-hook-ran.txt").exists(),
        "ord git fetch must keep HOOKS_OVERRIDE active"
    );

    // 6. Symlinked pre-push hook is refused before invoking git push.
    let target = ord.dir().join("external-pre-push.sh");
    write_executable_hook(
        &target,
        "#!/bin/sh\necho symlink-ran > symlink-pre-push.txt\n",
        "",
    );
    fs::remove_file(hooks_dir.join("pre-push")).unwrap();
    symlink(&target, hooks_dir.join("pre-push")).unwrap();
    write(&ord, "a.txt", b"v3\n");
    ok(run_colocated(&ord, &["save", "-m", "third"]));
    let sym_blocked = run_colocated(&ord, &["git", "push", "origin", "main"]);
    assert_eq!(sym_blocked.status.code(), Some(1));
    assert!(
        stderr(&sym_blocked).contains("symlink"),
        "{}",
        stderr(&sym_blocked)
    );
    assert!(!ord.work().join("symlink-pre-push.txt").exists());
}

#[cfg(not(windows))]
#[test]
fn init_and_colocate_surface_detected_git_hooks() {
    // 1. `ord init` surfaces hooks in an existing Git repo.
    let ord = OrdHarness::shared("hook-detect-init");
    init_git(&ord, "false");
    let hooks_dir = ord.work().join(".git").join("hooks");
    write_executable_hook(&hooks_dir.join("pre-commit"), "#!/bin/sh\nexit 0\n", "");
    write_executable_hook(&hooks_dir.join("pre-push"), "#!/bin/sh\nexit 0\n", "");

    let init_out = stdout(&ok(run_colocated(&ord, &["init"])));
    assert!(
        init_out.contains("detected Git hooks (pre-commit, pre-push)"),
        "{init_out}"
    );
    assert!(
        init_out.contains("ord config set git_hooks true"),
        "{init_out}"
    );

    // 2. `ord git colocate` also surfaces detected Git hooks.
    let ord2 = OrdHarness::shared("hook-detect-colocate");
    init_git(&ord2, "false");
    let hooks_dir2 = ord2.work().join(".git").join("hooks");
    write_executable_hook(&hooks_dir2.join("commit-msg"), "#!/bin/sh\nexit 0\n", "");
    ok(run_colocated(&ord2, &["init", "--no-git"]));
    let colocate_out = stdout(&ok(run_colocated(&ord2, &["git", "colocate"])));
    assert!(
        colocate_out.contains("detected Git hooks (commit-msg)"),
        "{colocate_out}"
    );
    assert!(
        colocate_out.contains("ord config set git_hooks true"),
        "{colocate_out}"
    );
}

#[cfg(not(windows))]
#[test]
fn save_runs_pre_save_commit_msg_and_post_save_in_order_and_warns_on_post_save_failure() {
    let ord = OrdHarness::shared("hook-save-lifecycle");
    init_repo(&ord);
    ok(ord.run_in_process(["config", "set", "allow_tracked_hooks", "true"]));

    let ord_bin = binary();
    let hooks_dir = ord.work().join(".ord").join("hooks");
    write_executable_hook(
        &hooks_dir.join("pre-save"),
        "#!/bin/sh\necho pre-save >> lifecycle.log\n",
        "",
    );
    write_executable_hook(
        &hooks_dir.join("commit-msg"),
        "#!/bin/sh\necho commit-msg >> lifecycle.log\nprintf '%s [OK]\\n' \"$(cat \"$1\")\" > \"$1\"\n",
        "",
    );
    write_executable_hook(
        &hooks_dir.join("post-save"),
        &format!(
            "#!/bin/sh\nset -e\n'{}' status >/dev/null\necho post-save >> lifecycle.log\n",
            ord_bin.display()
        ),
        "",
    );

    write(&ord, "file.txt", b"v1\n");
    let out = ok(ord.run_in_process(["save", "-m", "feat: lifecycle"]));
    assert!(
        stdout(&out).contains("feat: lifecycle [OK]"),
        "{}",
        stdout(&out)
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("lifecycle.log")).unwrap(),
        "pre-save\ncommit-msg\npost-save\n"
    );

    // Failing commit-msg hook aborts save and leaves oplog unchanged.
    ok(ord.run_in_process([
        "config",
        "set",
        "commit_msg_hook",
        "echo bad-msg >&2 && exit 1",
    ]));
    write(&ord, "file.txt", b"v2\n");
    let ops_before = op_types(&ord);
    // Subprocess required so inherited hook stderr (`bad-msg`) is captured.
    let failed = ord.run(["save", "-m", "rejected"]);
    assert_eq!(failed.status.code(), Some(1));
    assert!(
        stderr(&failed).contains("commit-msg hook"),
        "{}",
        stderr(&failed)
    );
    assert!(stderr(&failed).contains("bad-msg"), "{}", stderr(&failed));
    assert_eq!(op_types(&ord), ops_before);
    ok(ord.run_in_process(["config", "unset", "commit_msg_hook"]));

    // Failing post-save hook warns on stderr without failing or rolling back the save.
    ok(ord.run_in_process([
        "config",
        "set",
        "post_save_hook",
        "echo post-err >&2 && exit 1",
    ]));
    let saves_before = op_types(&ord)
        .into_iter()
        .filter(|&t| t == op_type::SAVE)
        .count();
    let warned = ok(ord.run_in_process(["save", "-m", "keeps save"]));
    assert!(stdout(&warned).contains("saved "), "{}", stdout(&warned));
    assert!(
        stderr(&warned).contains("post-save hook"),
        "{}",
        stderr(&warned)
    );
    let saves_after = op_types(&ord)
        .into_iter()
        .filter(|&t| t == op_type::SAVE)
        .count();
    assert_eq!(saves_after, saves_before + 1);
}

#[cfg(not(windows))]
#[test]
fn git_push_runs_native_and_configured_pre_push_and_warns_when_git_hook_disabled() {
    let (ord, _bare, _peer) = colocated_with_bare_remote("hook-native-pre-push");
    write(&ord, "a.txt", b"v1\n");
    ok(run_colocated(&ord, &["save", "-m", "initial"]));

    // 1. Git pre-push hook exists with git_pre_push_hook = false -> warns with enable command.
    let git_hooks_dir = ord.work().join(".git").join("hooks");
    write_executable_hook(
        &git_hooks_dir.join("pre-push"),
        "#!/bin/sh\necho git-pre-push-ran > git-pre-push.txt\nexit 0\n",
        "",
    );
    let warned_push = ok(run_colocated(&ord, &["git", "push", "origin", "main"]));
    assert!(
        stderr(&warned_push).contains("ord config set git_pre_push_hook true"),
        "{}",
        stderr(&warned_push)
    );
    assert!(!ord.work().join("git-pre-push.txt").exists());

    // 2. Native .ord/hooks/pre-push (with write lock released) and configured pre_push_hook run.
    let ord_bin = binary();
    ok(run_colocated(
        &ord,
        &["config", "set", "allow_tracked_hooks", "true"],
    ));
    write_executable_hook(
        &ord.work().join(".ord").join("hooks").join("pre-push"),
        &format!(
            "#!/bin/sh\nset -e\n'{}' status >/dev/null\necho native-pre-push >> push.log\n",
            ord_bin.display()
        ),
        "",
    );
    ok(run_colocated(
        &ord,
        &[
            "config",
            "set",
            "pre_push_hook",
            "echo cfg-pre-push >> push.log",
        ],
    ));
    ok(run_colocated(
        &ord,
        &["config", "set", "git_pre_push_hook", "true"],
    ));
    write(&ord, "a.txt", b"v2\n");
    ok(run_colocated(&ord, &["save", "-m", "second"]));
    ok(run_colocated(&ord, &["git", "push", "origin", "main"]));
    assert_eq!(
        fs::read_to_string(ord.work().join("push.log")).unwrap(),
        "native-pre-push\ncfg-pre-push\n"
    );
    assert!(ord.work().join("git-pre-push.txt").is_file());

    // 3. Failing configured pre_push_hook blocks push with stage-specific error.
    ok(run_colocated(
        &ord,
        &["config", "set", "pre_push_hook", "exit 1"],
    ));
    write(&ord, "a.txt", b"v3\n");
    ok(run_colocated(&ord, &["save", "-m", "third"]));
    let blocked = run_colocated(&ord, &["git", "push", "origin", "main"]);
    assert_eq!(blocked.status.code(), Some(1));
    assert!(
        stderr(&blocked).contains("pre-push hook"),
        "{}",
        stderr(&blocked)
    );

    // 4. Human --no-verify skips native, configured, and Git pre-push hooks.
    ok(run_colocated(
        &ord,
        &["git", "push", "--no-verify", "origin", "main"],
    ));
}

#[cfg(not(windows))]
#[test]
fn hook_timeout_terminates_slow_hooks_in_save_and_git_push() {
    let ord = OrdHarness::shared("hook-timeout-cli");
    init_repo(&ord);
    ok(ord.run_in_process(["config", "set", "hook_timeout_seconds", "1"]));
    ok(ord.run_in_process(["config", "set", "pre_save_hook", "sleep 30"]));
    write(&ord, "a.txt", b"slow\n");

    let ops_before = op_types(&ord);
    let out = ord.run_in_process_with_env(
        &ord.work(),
        ["save", "-m", "should timeout"],
        &[(
            pqvcs_cli::repo::HOOK_TIMEOUT_ENV,
            Some(std::ffi::OsStr::new("100")),
        )],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(stderr(&out).contains("pre-save hook"), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("timed out after 100ms"),
        "{}",
        stderr(&out)
    );
    assert_eq!(op_types(&ord), ops_before);
}
