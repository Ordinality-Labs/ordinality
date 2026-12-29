//! Integration tests for `ord workspace` (`add`, `list`, `forget`,
//! `update-stale`), `pqvcs/view/v3` encoding, concurrent `ord agent` runs
//! across workspaces, stale workspace recovery, and colocated linked Git
//! worktrees.

#[cfg(unix)]
use std::ffi::OsStr;
use std::fs;
#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use std::process::Command;
#[cfg(unix)]
use std::thread;

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::git::{
    colocated_repo, git_ok, ok_ord_in_process, ok_ord_in_process_in, run_ord_in_process_in,
};
#[cfg(unix)]
use pqvcs_cli_test_support::git::{ord_command, run_ord_in_process_with_env};
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

mod git_sync;
mod rebase_conflicts;

#[cfg(unix)]
fn ord_cmd_in(ord: &OrdHarness, dir: &Path, args: &[&str]) -> Command {
    let mut cmd = ord_command(ord, args);
    cmd.current_dir(dir);
    cmd
}

#[test]
fn workspace_lifecycle_preserves_v1_for_single_workspace_and_uses_v3_for_multi() {
    let ord = OrdHarness::shared("ws-lifecycle");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("base.txt"), b"v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "initial commit"]);

    // Single-workspace repos must continue encoding View as pqvcs/view/v1.
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let view_id = idx.current_view().unwrap();
        let raw = repo.store().get(view_id).unwrap();
        let tag = b"pqvcs/view/v1";
        assert!(
            raw.windows(tag.len()).any(|w| w == tag),
            "expected pqvcs/view/v1 for single-workspace repo"
        );
    }

    // Add a secondary workspace.
    let ws2 = ord.work().parent().unwrap().join("ws2");
    let add_out = ok_ord_in_process(
        &ord,
        &[
            "workspace",
            "add",
            ws2.to_str().unwrap(),
            "--name",
            "worker",
        ],
    );
    assert!(
        stdout(&add_out).contains("added workspace worker"),
        "{}",
        stdout(&add_out)
    );
    assert_eq!(fs::read_to_string(ws2.join("base.txt")).unwrap(), "v1\n");

    // Multi-workspace repo now encodes View as pqvcs/view/v3.
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let view_id = idx.current_view().unwrap();
        let raw = repo.store().get(view_id).unwrap();
        let tag = b"pqvcs/view/v3";
        assert!(
            raw.windows(tag.len()).any(|w| w == tag),
            "expected pqvcs/view/v3 after adding second workspace"
        );
    }

    // List workspaces from both default and worker.
    let list_default = ok_ord_in_process(&ord, &["workspace", "list"]);
    let list_text = stdout(&list_default);
    assert!(list_text.contains("* default:"), "{list_text}");
    assert!(list_text.contains("  worker:"), "{list_text}");

    let list_worker = ok_ord_in_process_in(&ord, &ws2, &["workspace", "list", "--json"]);
    let json_text = stdout(&list_worker);
    assert!(
        json_text.contains("\"name\":\"worker\",\"current\":true"),
        "{json_text}"
    );

    // Edit & save in worker; default working copy must remain isolated.
    fs::write(ws2.join("worker_only.txt"), b"from worker\n").unwrap();
    ok_ord_in_process_in(&ord, &ws2, &["save", "-m", "worker save"]);
    assert!(!ord.work().join("worker_only.txt").exists());

    // Offline verify passes across v1 and v3 views and WORKSPACE ops.
    ok_ord_in_process(&ord, &["verify"]);

    // Forget the secondary workspace.
    ok_ord_in_process(&ord, &["workspace", "forget", "worker"]);
    let list_after = ok_ord_in_process(&ord, &["workspace", "list"]);
    assert!(
        !stdout(&list_after).contains("worker"),
        "{}",
        stdout(&list_after)
    );

    // Accessing the forgotten workspace reports an error cleanly.
    let forgotten = run_ord_in_process_in(&ord, &ws2, &["status"]);
    assert!(!forgotten.status.success());
    assert!(
        stderr(&forgotten).contains("forgotten"),
        "{}",
        stderr(&forgotten)
    );

    ok_ord_in_process(&ord, &["verify"]);
}

#[cfg(unix)]
#[test]
fn concurrent_agent_runs_across_separate_workspaces_do_not_block_or_mix_attribution() {
    let ord = OrdHarness::shared("ws-concurrent-agents");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("shared.txt"), b"base\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "base"]);

    let ws2 = ord.work().parent().unwrap().join("ws-agent-2");
    ok_ord_in_process(
        &ord,
        &[
            "workspace",
            "add",
            ws2.to_str().unwrap(),
            "--name",
            "agent2",
        ],
    );

    let ready1 = ord.dir().join("agent1.ready");
    let ready2 = ord.dir().join("agent2.ready");
    let go = ord.dir().join("agents.go");

    let dir1 = ord.work().to_path_buf();
    let dir2 = ws2.clone();
    let mut cmd1 = ord_cmd_in(
        &ord,
        &dir1,
        &[
            "agent",
            "--",
            "sh",
            "-c",
            "printf ready > \"$ORD_TEST_READY\"; while [ ! -f \"$ORD_TEST_GO\" ]; do :; done; echo from-default > default_file.txt",
        ],
    );
    cmd1.env("ORD_TEST_READY", &ready1)
        .env("ORD_TEST_GO", &go)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut cmd2 = ord_cmd_in(
        &ord,
        &dir2,
        &[
            "agent",
            "--",
            "sh",
            "-c",
            "printf ready > \"$ORD_TEST_READY\"; while [ ! -f \"$ORD_TEST_GO\" ]; do :; done; echo from-agent2 > agent2_file.txt",
        ],
    );
    cmd2.env("ORD_TEST_READY", &ready2)
        .env("ORD_TEST_GO", &go)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());

    let mut child1 = cmd1.spawn().unwrap();
    let mut child2 = cmd2.spawn().unwrap();

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !(ready1.exists() && ready2.exists()) {
        if let Some(status) = child1.try_wait().unwrap() {
            let _ = fs::write(&go, b"go\n");
            let _ = child2.wait();
            panic!("default agent exited before barrier ({status})");
        }
        if let Some(status) = child2.try_wait().unwrap() {
            let _ = fs::write(&go, b"go\n");
            let _ = child1.wait();
            panic!("ws2 agent exited before barrier ({status})");
        }
        if std::time::Instant::now() >= deadline {
            let _ = fs::write(&go, b"go\n");
            let _ = child1.kill();
            let _ = child2.kill();
            let _ = child1.wait();
            let _ = child2.wait();
            panic!("timed out waiting for concurrent agent workers to reach barrier");
        }
        thread::sleep(std::time::Duration::from_millis(2));
    }

    fs::write(&go, b"go\n").unwrap();

    let out1 = child1.wait_with_output().unwrap();
    let out2 = child2.wait_with_output().unwrap();

    assert!(
        out1.status.success(),
        "default agent failed:\nstdout: {}\nstderr: {}",
        stdout(&out1),
        stderr(&out1)
    );
    assert!(
        out2.status.success(),
        "ws2 agent failed:\nstdout: {}\nstderr: {}",
        stdout(&out2),
        stderr(&out2)
    );

    // Files stay isolated to their respective workspaces.
    assert!(dir1.join("default_file.txt").exists());
    assert!(!dir1.join("agent2_file.txt").exists());
    assert!(dir2.join("agent2_file.txt").exists());
    assert!(!dir2.join("default_file.txt").exists());

    // Both runs are recorded and offline verification passes.
    let agent_list = ok_ord_in_process(&ord, &["agent", "list", "--json"]);
    let list_json = stdout(&agent_list);
    assert!(list_json.contains("\"runs\":["), "{list_json}");
    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn stale_workspace_is_detected_and_recovered_with_update_stale() {
    let ord = OrdHarness::shared("ws-stale");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("file.txt"), b"v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "v1"]);

    let ws2 = ord.work().parent().unwrap().join("ws-stale-2");
    ok_ord_in_process(
        &ord,
        &["workspace", "add", ws2.to_str().unwrap(), "--name", "ws2"],
    );

    // Edit in ws2 and snapshot via status (or save a commit in ws2).
    fs::write(ws2.join("ws2.txt"), b"feature\n").unwrap();
    ok_ord_in_process_in(&ord, &ws2, &["save", "-m", "ws2 feature"]);

    // Advance default to v2.
    fs::write(ord.work().join("file.txt"), b"v2\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "v2"]);

    // Rebase ws2's feature commit (and its working-copy descendant) from default onto @- (v2),
    // making ws2 stale on disk.
    let ws2_feature_rev = {
        let repo = Repo::open(&ws2, LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let view_id = idx.current_view().unwrap();
        let view =
            pqvcs_kernel::history::View::decode(&repo.store().get(view_id).unwrap()).unwrap();
        let wc_rev = view.workspace(b"ws2").unwrap().clone();
        let wc_change =
            pqvcs_kernel::history::Change::decode(&repo.store().get(&wc_rev).unwrap()).unwrap();
        let feature_rev = wc_change.parents.first().unwrap();
        hex::encode(&feature_rev.digest()[..6])
    };
    ok_ord_in_process(&ord, &["rebase", "-s", &ws2_feature_rev, "-d", "@-"]);

    // Running a writing command in ws2 detects the stale working copy.
    let stale_out = run_ord_in_process_in(&ord, &ws2, &["save", "-m", "should fail"]);
    assert!(!stale_out.status.success());
    assert!(
        stderr(&stale_out).contains("update-stale"),
        "{}",
        stderr(&stale_out)
    );

    // Running `ord workspace update-stale` brings ws2 up to date.
    let update_out = ok_ord_in_process_in(&ord, &ws2, &["workspace", "update-stale"]);
    assert!(
        stdout(&update_out).contains("updated workspace ws2"),
        "{}",
        stdout(&update_out)
    );
    assert_eq!(fs::read_to_string(ws2.join("file.txt")).unwrap(), "v2\n");
    assert_eq!(
        fs::read_to_string(ws2.join("ws2.txt")).unwrap(),
        "feature\n"
    );

    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn colocated_linked_git_worktree_creation_attachment_and_sync() {
    let ord = colocated_repo("ws-colocated");
    fs::write(ord.work().join("README.md"), b"initial\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "initial"]);

    // 1. `ord workspace add` creates a linked Git worktree automatically.
    let wt1 = ord.work().parent().unwrap().join("wt1");
    let add_out = ok_ord_in_process(
        &ord,
        &[
            "workspace",
            "add",
            wt1.to_str().unwrap(),
            "--name",
            "wt1",
            "--json",
        ],
    );
    let add_json = stdout(&add_out);
    assert!(add_json.contains("\"git_worktree\":true"), "{add_json}");
    assert!(
        wt1.join(".git").is_file(),
        "linked worktree .git must be a gitfile"
    );
    let exclude = fs::read_to_string(ord.work().join(".git/info/exclude")).unwrap();
    assert!(exclude.lines().any(|l| l == "/.ord/"), "{exclude}");

    // Work inside wt1 and sync with Git.
    fs::write(wt1.join("wt1.txt"), b"from wt1\n").unwrap();
    ok_ord_in_process_in(&ord, &wt1, &["save", "-m", "wt1 commit"]);
    ok_ord_in_process_in(&ord, &wt1, &["git", "sync"]);

    // 2. Attach an already-existing linked Git worktree.
    let wt2 = ord.work().parent().unwrap().join("wt2");
    git_ok(
        &ord,
        &["worktree", "add", "--detach", wt2.to_str().unwrap(), "HEAD"],
    );
    ok_ord_in_process(
        &ord,
        &["workspace", "add", wt2.to_str().unwrap(), "--name", "wt2"],
    );
    assert!(wt2.join(".ord/workspace").is_file());

    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn workspace_add_rolls_back_atomically_on_failure() {
    let ord = OrdHarness::shared("ws-atomic");
    ok_ord_in_process(&ord, &["init", "--no-git"]);
    fs::write(ord.work().join("a.txt"), b"a\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "init"]);

    // Target path is a regular file, not a directory.
    let blocking_file = ord.work().parent().unwrap().join("not-a-dir");
    fs::write(&blocking_file, b"file").unwrap();

    let out = run_ord_in_process_in(
        &ord,
        &ord.work(),
        &[
            "workspace",
            "add",
            blocking_file.to_str().unwrap(),
            "--name",
            "broken",
        ],
    );
    assert!(!out.status.success());

    // Shared View must not contain the failed workspace.
    let list_out = ok_ord_in_process(&ord, &["workspace", "list"]);
    assert!(
        !stdout(&list_out).contains("broken"),
        "{}",
        stdout(&list_out)
    );
    ok_ord_in_process(&ord, &["verify"]);
}

#[cfg(unix)]
#[test]
fn workspace_add_and_rollback_succeed_with_ord_git_and_nonexistent_path() {
    use std::os::unix::fs::PermissionsExt;

    let git_exe = pqvcs_cli_git::git::binary::find_on_path()
        .expect("real git binary must be on PATH for integration tests");

    let ord = colocated_repo("ws-ord-git-isolated");
    fs::write(ord.work().join("README.md"), b"initial\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "initial"]);

    // 1. `ord workspace add` succeeds when ORD_GIT is set and PATH=/nonexistent.
    let wt1 = ord.work().parent().unwrap().join("wt-ord-git");
    let add_out = run_ord_in_process_with_env(
        &ord,
        &ord.work(),
        [
            "workspace",
            "add",
            wt1.to_str().unwrap(),
            "--name",
            "wt-ord-git",
            "--json",
        ],
        &[
            ("ORD_GIT", Some(git_exe.as_os_str())),
            ("PATH", Some(OsStr::new("/nonexistent"))),
        ],
    );
    assert!(
        add_out.status.success(),
        "ord workspace add failed with ORD_GIT and PATH=/nonexistent:\nstdout: {}\nstderr: {}",
        stdout(&add_out),
        stderr(&add_out)
    );
    assert!(
        stdout(&add_out).contains("\"git_worktree\":true"),
        "{}",
        stdout(&add_out)
    );
    assert!(wt1.join(".git").is_file());
    assert!(wt1.join(".ord/workspace").is_file());

    // 2. Rollback worktree removal also succeeds with ORD_GIT and PATH=/nonexistent.
    // Remove `/.ord/` from `.git/info/exclude` and make it read-only so
    // `colocate::add_exclude_for_root` fails right after `git worktree add`.
    let exclude_path = ord.work().join(".git/info/exclude");
    let original_exclude = fs::read_to_string(&exclude_path).unwrap();
    fs::write(&exclude_path, "# empty exclude\n").unwrap();
    fs::set_permissions(&exclude_path, fs::Permissions::from_mode(0o444)).unwrap();

    let wt_rollback = ord.work().parent().unwrap().join("wt-rollback");
    let rollback_out = run_ord_in_process_with_env(
        &ord,
        &ord.work(),
        [
            "workspace",
            "add",
            wt_rollback.to_str().unwrap(),
            "--name",
            "wt-rollback",
        ],
        &[
            ("ORD_GIT", Some(git_exe.as_os_str())),
            ("PATH", Some(OsStr::new("/nonexistent"))),
        ],
    );

    // Restore permissions and content before asserting so cleanup always works.
    fs::set_permissions(&exclude_path, fs::Permissions::from_mode(0o644)).unwrap();
    fs::write(&exclude_path, original_exclude).unwrap();

    assert!(
        !rollback_out.status.success(),
        "expected workspace add to fail when .git/info/exclude is read-only"
    );
    assert!(
        !wt_rollback.exists(),
        "rollback should have removed linked Git worktree at {}",
        wt_rollback.display()
    );
    assert!(
        !ord.work().join(".git/worktrees/wt-rollback").exists(),
        "rollback should have unregistered linked Git worktree metadata"
    );
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if c == 'm' {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[test]
fn workspace_presentation_styling_time_quiet_escaping_and_json_parity() {
    let ord = OrdHarness::shared("ws-presentation");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("a.txt"), b"v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "base"]);
    ok_ord_in_process(&ord, &["describe", "-m", "wc \x1b[31mhostile\ndesc"]);

    let ws2 = ord.work().parent().unwrap().join("ws-pres-2");
    let add_colored = ok_ord_in_process(
        &ord,
        &[
            "--color=always",
            "workspace",
            "add",
            ws2.to_str().unwrap(),
            "--name",
            "worker",
        ],
    );
    let add_text = stdout(&add_colored);
    assert!(add_text.contains("\x1b[1;32madded\x1b[0m"), "{add_text:?}");
    assert!(add_text.contains("\x1b[1;36mworker\x1b[0m"), "{add_text:?}");
    assert!(
        strip_ansi(&add_text).contains("added workspace worker at "),
        "{add_text:?}"
    );

    // `workspace list` styled vs plain parity, timestamps, dim `(no description)`, escaping.
    let colored = ok_ord_in_process(
        &ord,
        &[
            "--color=always",
            "--time=utc",
            "--no-pager",
            "workspace",
            "list",
        ],
    );
    let plain = ok_ord_in_process(
        &ord,
        &[
            "--color=never",
            "--time=utc",
            "--no-pager",
            "workspace",
            "list",
        ],
    );
    let colored_text = stdout(&colored);
    let plain_text = stdout(&plain);
    assert!(
        colored_text.contains("\x1b[1;32m*\x1b[0m"),
        "{colored_text:?}"
    );
    assert!(
        colored_text.contains("\x1b[1;36mdefault\x1b[0m"),
        "{colored_text:?}"
    );
    assert!(
        colored_text.contains("\x1b[2m(no description)\x1b[0m"),
        "{colored_text:?}"
    );
    assert!(colored_text.contains("\x1b[36m"), "{colored_text:?}");
    assert!(!plain_text.contains('\x1b'), "{plain_text:?}");
    assert_eq!(strip_ansi(&colored_text), plain_text);
    assert!(
        plain_text.contains("wc \\x1b[31mhostile\\x0adesc"),
        "{plain_text}"
    );

    let rel = stdout(&ok_ord_in_process(
        &ord,
        &["--color=never", "--time=relative", "workspace", "list"],
    ));
    assert!(rel.contains("just now") || rel.contains("ago"), "{rel}");

    let quiet_list = ok_ord_in_process(&ord, &["--quiet", "workspace", "list"]);
    assert!(stdout(&quiet_list).is_empty(), "{}", stdout(&quiet_list));

    // Snapshot warnings and mutation stdout suppressed by `--quiet`.
    fs::create_dir_all(ord.work().join("nested")).unwrap();
    fs::write(ord.work().join("nested/keep.txt"), b"x\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "track nested"]);
    fs::create_dir_all(ord.work().join("nested/.git")).unwrap();
    let ws3 = ord.work().parent().unwrap().join("ws-pres-3");
    let warn_normal = ok_ord_in_process(
        &ord,
        &[
            "workspace",
            "add",
            ws3.to_str().unwrap(),
            "--name",
            "warnws",
        ],
    );
    assert!(
        stderr(&warn_normal).contains("ord: warning:"),
        "{}",
        stderr(&warn_normal)
    );
    let warn_quiet = ok_ord_in_process(&ord, &["--quiet", "workspace", "forget", "warnws"]);
    assert!(stdout(&warn_quiet).is_empty(), "{}", stdout(&warn_quiet));
    assert!(stderr(&warn_quiet).is_empty(), "{}", stderr(&warn_quiet));

    // `--json` parity under `--color=always`.
    let json_colored = stdout(&ok_ord_in_process(
        &ord,
        &["--color=always", "workspace", "list", "--json"],
    ));
    let json_plain = stdout(&ok_ord_in_process(
        &ord,
        &["--color=never", "workspace", "list", "--json"],
    ));
    assert!(!json_colored.contains('\x1b'), "{json_colored:?}");
    assert_eq!(json_colored, json_plain);
}

#[test]
fn linked_worktree_init_colocate_excludes_and_bridged_hooks() {
    let ord = OrdHarness::shared("linked-wt-bridge");
    git_ok(&ord, &["init", "--quiet", "--template=", "-b", "main"]);
    fs::write(ord.work().join("base.txt"), b"base\n").unwrap();
    git_ok(&ord, &["add", "base.txt"]);
    git_ok(&ord, &["commit", "-m", "initial"]);

    // Add a shared ignore pattern in primary `.git/info/exclude`.
    let common_exclude = ord.work().join(".git/info/exclude");
    fs::create_dir_all(common_exclude.parent().unwrap()).unwrap();
    let mut exclude_content = fs::read_to_string(&common_exclude).unwrap_or_default();
    exclude_content.push_str("\n*.ignored-by-common\n");
    fs::write(&common_exclude, exclude_content).unwrap();

    // Install a shared executable `pre-commit` hook in primary `.git/hooks`.
    let hook_marker_name = "shared-hook-ran.ignored-by-common";
    #[cfg(windows)]
    let shared_hook = ord.work().join(".git/hooks/pre-commit.cmd");
    #[cfg(not(windows))]
    let shared_hook = ord.work().join(".git/hooks/pre-commit");
    fs::create_dir_all(shared_hook.parent().unwrap()).unwrap();
    #[cfg(windows)]
    {
        fs::write(
            &shared_hook,
            format!("@echo off\r\necho ran> {hook_marker_name}\r\nexit /b 0\r\n"),
        )
        .unwrap();
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::write(
            &shared_hook,
            format!("#!/bin/sh\necho ran > {hook_marker_name}\nexit 0\n"),
        )
        .unwrap();
        fs::set_permissions(&shared_hook, fs::Permissions::from_mode(0o755)).unwrap();
    }

    // 1. `ord init` inside a linked Git worktree reports shared hooks in common_dir/hooks.
    let wt_init = ord.work().parent().unwrap().join("wt-init");
    git_ok(
        &ord,
        &[
            "worktree",
            "add",
            "-b",
            "wt-init-branch",
            wt_init.to_str().unwrap(),
            "HEAD",
        ],
    );
    let init_out = ok_ord_in_process_in(&ord, &wt_init, &["init"]);
    let init_text = stdout(&init_out);
    assert!(
        init_text.contains("note: detected Git hooks (pre-commit)"),
        "expected shared hook onboarding notice in ord init output:\n{init_text}"
    );

    // 2. Snapshots in the linked worktree honor `common_dir/info/exclude` and
    //    bridged `pre-commit` hooks run without missing-config errors.
    ok_ord_in_process_in(&ord, &wt_init, &["config", "set", "git_hooks", "true"]);
    fs::write(wt_init.join("keep.txt"), b"tracked\n").unwrap();
    fs::write(wt_init.join("skip.ignored-by-common"), b"ignored\n").unwrap();

    let status_before = ok_ord_in_process_in(&ord, &wt_init, &["status"]);
    let status_before_text = stdout(&status_before);
    assert!(
        status_before_text.contains("keep.txt"),
        "expected keep.txt in status:\n{status_before_text}"
    );
    assert!(
        !status_before_text.contains("skip.ignored-by-common"),
        "common_dir/info/exclude pattern must be ignored in linked worktree:\n{status_before_text}"
    );

    ok_ord_in_process_in(&ord, &wt_init, &["save", "-m", "linked wt save"]);
    assert!(
        wt_init.join(hook_marker_name).is_file(),
        "expected bridged shared pre-commit hook to run during ord save in linked worktree"
    );

    // `ord status` on the clean linked worktree succeeds (using common_dir/config fast path).
    let status_after = ok_ord_in_process_in(&ord, &wt_init, &["status"]);
    assert!(
        !stdout(&status_after).contains("skip.ignored-by-common"),
        "{}",
        stdout(&status_after)
    );

    // 3. `ord git colocate` inside a linked Git worktree reports shared hooks in common_dir/hooks.
    let wt_colocate = ord.work().parent().unwrap().join("wt-colocate");
    git_ok(
        &ord,
        &[
            "worktree",
            "add",
            "-b",
            "wt-colocate-branch",
            wt_colocate.to_str().unwrap(),
            "HEAD",
        ],
    );
    ok_ord_in_process_in(&ord, &wt_colocate, &["init", "--no-git"]);
    let colocate_out = ok_ord_in_process_in(&ord, &wt_colocate, &["git", "colocate"]);
    let colocate_text = stdout(&colocate_out);
    assert!(
        colocate_text.contains("note: detected Git hooks (pre-commit)"),
        "expected shared hook onboarding notice in ord git colocate output:\n{colocate_text}"
    );
}

#[test]
fn secondary_workspace_switch_and_restore_isolate_wc_state_journal() {
    let ord = OrdHarness::shared("ws-secondary-journal-isolation");
    ok_ord_in_process(&ord, &["init", "--no-git"]);
    for i in 0..60usize {
        fs::write(
            ord.work().join(format!("f{i:03}.txt")),
            format!("v1-{i:03}\n"),
        )
        .unwrap();
    }
    ok_ord_in_process(&ord, &["save", "-m", "v1"]);
    ok_ord_in_process(&ord, &["switch", "-c", "v2"]);
    fs::write(ord.work().join("f000.txt"), b"v2-000\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "v2"]);
    ok_ord_in_process(&ord, &["switch", "main"]);

    let ws2 = ord.work().parent().unwrap().join("ws2-journal");
    ok_ord_in_process(
        &ord,
        &["workspace", "add", ws2.to_str().unwrap(), "--name", "ws2"],
    );

    // Compact primary state after `workspace add` so primary `.ord/wc-state.journal`
    // is absent before secondary workspace operations begin.
    let primary_base_path = ord.work().join(".ord/wc-state");
    let primary_jpath = ord.work().join(".ord/wc-state.journal");
    if primary_jpath.exists() {
        let primary_repo =
            pqvcs_cli_core::repo::Repo::open(&ord.work(), pqvcs_cli_core::repo::LockMode::Write)
                .unwrap();
        let st = pqvcs_cli_core::wc::state::WcState::load(&primary_repo).unwrap();
        st.save(&primary_repo).unwrap();
    }
    let primary_base_bytes = fs::read(&primary_base_path).unwrap();
    assert!(!primary_jpath.exists());

    let ws2_base_path = ws2.join(".ord/wc-state");
    let ws2_jpath = ws2.join(".ord/wc-state.journal");
    assert!(ws2_base_path.exists());
    let ws2_base_bytes = fs::read(&ws2_base_path).unwrap();

    // Run `ord switch v2` inside the secondary workspace.
    ok_ord_in_process_in(&ord, &ws2, &["switch", "v2"]);
    assert_eq!(fs::read(ws2.join("f000.txt")).unwrap(), b"v2-000\n");
    assert!(
        ws2_jpath.exists(),
        "secondary switch must write secondary journal"
    );
    assert_eq!(
        fs::read(&ws2_base_path).unwrap(),
        ws2_base_bytes,
        "secondary switch must not rewrite secondary base wc-state"
    );
    assert!(
        !primary_jpath.exists(),
        "secondary switch must never touch primary .ord/wc-state.journal"
    );
    assert_eq!(fs::read(&primary_base_path).unwrap(), primary_base_bytes);

    // Edit one file and run `ord restore` inside the secondary workspace.
    let jlen_after_switch = fs::metadata(&ws2_jpath).unwrap().len();
    fs::write(ws2.join("f000.txt"), b"ws2-dirty\n").unwrap();
    ok_ord_in_process_in(&ord, &ws2, &["restore", "f000.txt"]);
    assert_eq!(fs::read(ws2.join("f000.txt")).unwrap(), b"v2-000\n");
    assert!(ws2_jpath.exists());
    assert!(
        fs::metadata(&ws2_jpath).unwrap().len() > jlen_after_switch,
        "secondary restore must append to secondary .ord/wc-state.journal"
    );
    assert_eq!(fs::read(&ws2_base_path).unwrap(), ws2_base_bytes);

    // Primary workspace files and metadata must be completely untouched.
    assert!(!primary_jpath.exists());
    assert_eq!(fs::read(&primary_base_path).unwrap(), primary_base_bytes);
    assert_eq!(fs::read(ord.work().join("f000.txt")).unwrap(), b"v1-000\n");
    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn colocated_export_pending_marker_isolated_per_workspace_and_swept_by_gc() {
    use pqvcs_cli_test_support::git::{ok, ord_command};

    let ord = colocated_repo("ws-export-pending-isolation");
    fs::write(ord.work().join("shared.txt"), b"base\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "base"]);

    // Create a secondary colocated linked worktree workspace `wt1`.
    let wt1 = ord.work().parent().unwrap().join("wt1");
    ok_ord_in_process(
        &ord,
        &["workspace", "add", wt1.to_str().unwrap(), "--name", "wt1"],
    );

    let git_in = |dir: &std::path::Path, args: &[&str]| {
        let mut cmd = std::process::Command::new("git");
        cmd.current_dir(dir)
            .env("GIT_AUTHOR_NAME", "Test User")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test User")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .args(args);
        cmd.output().expect("spawn git")
    };

    // Resolve `wt1`'s worktree-specific git_dir so we can simulate `index.lock`
    // contention and an active Git rebase in `wt1`.
    let wt1_git_dir_out = git_in(&wt1, &["rev-parse", "--absolute-git-dir"]);
    assert!(wt1_git_dir_out.status.success());
    let wt1_git_dir =
        std::path::PathBuf::from(String::from_utf8_lossy(&wt1_git_dir_out.stdout).trim());
    let wt1_index_lock = wt1_git_dir.join("index.lock");
    fs::write(&wt1_index_lock, b"external Git lock\n").unwrap();

    // Run a write command in `wt1` while `wt1`'s `index.lock` is held; the
    // bridge must defer the index update into `wt1/.ord/git/export-pending`.
    fs::write(wt1.join("wt1_note.txt"), b"deferred in wt1\n").unwrap();
    let mut wt1_save = ord_command(&ord, &["save", "-m", "wt1 deferred save"]);
    wt1_save.current_dir(&wt1);
    #[cfg(debug_assertions)]
    wt1_save.env(pqvcs_cli::git::sync::INDEX_RETRY_DELAY_ENV, "0");
    ok(wt1_save);
    fs::remove_file(&wt1_index_lock).unwrap();

    let primary_marker = ord.work().join(".ord/git/export-pending");
    let wt1_marker = wt1.join(".ord/git/export-pending");
    assert!(
        !primary_marker.exists(),
        "secondary deferral must not write primary .ord/git/export-pending"
    );
    assert!(
        wt1_marker.is_file(),
        "secondary deferral must write wt1/.ord/git/export-pending"
    );
    let wt1_marker_bytes = fs::read(&wt1_marker).unwrap();
    let wt1_marker_text = String::from_utf8_lossy(&wt1_marker_bytes);
    assert!(
        wt1_marker_text.contains("workspace = wt1\n"),
        "marker must record owning workspace: {wt1_marker_text}"
    );
    assert!(
        wt1_marker_text.contains("index = pending\n"),
        "marker must record pending index update: {wt1_marker_text}"
    );

    // Mark an active Git rebase in `wt1`'s git_dir so recovery in `wt1`
    // remains deferred until the rebase ends.
    let wt1_rebase_dir = wt1_git_dir.join("rebase-merge");
    fs::create_dir_all(&wt1_rebase_dir).unwrap();

    // `ord status` in primary must be clean; `ord status` in `wt1` must flag
    // the pending index update.
    let primary_status = stdout(&ok_ord_in_process(&ord, &["status"]));
    assert!(
        !primary_status.contains("index update: pending"),
        "primary status must not show wt1 pending index update:\n{primary_status}"
    );
    let wt1_status = stdout(&ok_ord_in_process_in(&ord, &wt1, &["status"]));
    assert!(
        wt1_status.contains("index update: pending"),
        "wt1 status must show its own pending index update:\n{wt1_status}"
    );

    // A write command in primary must not touch `wt1`'s marker or leave
    // primary's Git index dirty.
    fs::write(ord.work().join("primary_only.txt"), b"primary ok\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "primary write"]);
    assert!(
        !primary_marker.exists(),
        "primary write must not leave primary export-pending"
    );
    assert_eq!(
        fs::read(&wt1_marker).unwrap(),
        wt1_marker_bytes,
        "primary write must leave wt1 export-pending untouched"
    );
    let primary_git_status = git_in(&ord.work(), &["status", "--porcelain"]);
    assert!(primary_git_status.status.success());
    assert!(
        primary_git_status.stdout.is_empty(),
        "primary Git index/worktree must remain clean: {}",
        String::from_utf8_lossy(&primary_git_status.stdout)
    );

    // While the rebase is still active in `wt1`, `ord git sync` in `wt1`
    // leaves `wt1/.ord/git/export-pending` intact.
    ok_ord_in_process_in(&ord, &wt1, &["git", "sync"]);
    assert!(
        wt1_marker.is_file(),
        "wt1 marker must remain while rebase is still active"
    );

    // Finish/abort the rebase in `wt1` and run `ord git sync` in `wt1` to
    // complete the deferred index update and remove `wt1`'s local marker.
    fs::remove_dir_all(&wt1_rebase_dir).unwrap();
    ok_ord_in_process_in(&ord, &wt1, &["git", "sync"]);
    assert!(
        !wt1_marker.exists(),
        "ord git sync in wt1 must remove wt1/.ord/git/export-pending"
    );
    let wt1_staged = git_in(&wt1, &["show", ":wt1_note.txt"]);
    assert!(wt1_staged.status.success());
    assert_eq!(
        wt1_staged.stdout, b"deferred in wt1\n",
        "deferred index update in wt1 must have applied"
    );
    let wt1_status_after = stdout(&ok_ord_in_process_in(&ord, &wt1, &["status"]));
    assert!(
        !wt1_status_after.contains("index update: pending"),
        "wt1 status must be clear after git sync:\n{wt1_status_after}"
    );

    // `ord gc` run in `wt1` must sweep orphaned `export-pending.tmp-*` files
    // from `wt1/.ord/git/`.
    let wt1_orphan_tmp = wt1.join(".ord/git/export-pending.tmp-999-1");
    fs::create_dir_all(wt1_orphan_tmp.parent().unwrap()).unwrap();
    fs::write(&wt1_orphan_tmp, b"orphaned temp").unwrap();
    ok_ord_in_process_in(&ord, &wt1, &["gc"]);
    assert!(
        !wt1_orphan_tmp.exists(),
        "ord gc in secondary workspace must sweep wt1/.ord/git/export-pending.tmp-*"
    );
}
