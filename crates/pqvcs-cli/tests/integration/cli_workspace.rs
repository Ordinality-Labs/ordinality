//! Integration tests for `ord workspace` (`add`, `list`, `forget`,
//! `update-stale`), `pqvcs/view/v3` encoding, concurrent `ord agent` runs
//! across workspaces, stale workspace recovery, and colocated linked Git
//! worktrees.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};
#[cfg(unix)]
use std::thread;

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::git::{colocated_repo, git_ok, ok, ord_command};
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

fn ord_in(ord: &OrdHarness, dir: &Path, args: &[&str]) -> Command {
    let mut cmd = ord_command(ord, args);
    cmd.current_dir(dir);
    cmd
}

fn run_ord_in(ord: &OrdHarness, dir: &Path, args: &[&str]) -> Output {
    ord_in(ord, dir, args).output().unwrap()
}

#[test]
fn workspace_lifecycle_preserves_v1_for_single_workspace_and_uses_v3_for_multi() {
    let ord = OrdHarness::new("ws-lifecycle");
    ok(ord_command(&ord, &["init", "--no-git"]));

    fs::write(ord.work().join("base.txt"), b"v1\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "initial commit"]));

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
    let add_out = ok(ord_command(
        &ord,
        &[
            "workspace",
            "add",
            ws2.to_str().unwrap(),
            "--name",
            "worker",
        ],
    ));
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
    let list_default = ok(ord_command(&ord, &["workspace", "list"]));
    let list_text = stdout(&list_default);
    assert!(list_text.contains("* default:"), "{list_text}");
    assert!(list_text.contains("  worker:"), "{list_text}");

    let list_worker = ok(ord_in(&ord, &ws2, &["workspace", "list", "--json"]));
    let json_text = stdout(&list_worker);
    assert!(
        json_text.contains("\"name\":\"worker\",\"current\":true"),
        "{json_text}"
    );

    // Edit & save in worker; default working copy must remain isolated.
    fs::write(ws2.join("worker_only.txt"), b"from worker\n").unwrap();
    ok(ord_in(&ord, &ws2, &["save", "-m", "worker save"]));
    assert!(!ord.work().join("worker_only.txt").exists());

    // Offline verify passes across v1 and v3 views and WORKSPACE ops.
    ok(ord_command(&ord, &["verify"]));

    // Forget the secondary workspace.
    ok(ord_command(&ord, &["workspace", "forget", "worker"]));
    let list_after = ok(ord_command(&ord, &["workspace", "list"]));
    assert!(
        !stdout(&list_after).contains("worker"),
        "{}",
        stdout(&list_after)
    );

    // Accessing the forgotten workspace reports an error cleanly.
    let forgotten = run_ord_in(&ord, &ws2, &["status"]);
    assert!(!forgotten.status.success());
    assert!(
        stderr(&forgotten).contains("forgotten"),
        "{}",
        stderr(&forgotten)
    );

    ok(ord_command(&ord, &["verify"]));
}

#[cfg(unix)]
#[test]
fn concurrent_agent_runs_across_separate_workspaces_do_not_block_or_mix_attribution() {
    let ord = OrdHarness::new("ws-concurrent-agents");
    ok(ord_command(&ord, &["init", "--no-git"]));

    fs::write(ord.work().join("shared.txt"), b"base\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "base"]));

    let ws2 = ord.work().parent().unwrap().join("ws-agent-2");
    ok(ord_command(
        &ord,
        &[
            "workspace",
            "add",
            ws2.to_str().unwrap(),
            "--name",
            "agent2",
        ],
    ));

    let ready1 = ord.dir().join("agent1.ready");
    let ready2 = ord.dir().join("agent2.ready");
    let go = ord.dir().join("agents.go");

    let dir1 = ord.work().to_path_buf();
    let dir2 = ws2.clone();
    let mut cmd1 = ord_in(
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
    let mut cmd2 = ord_in(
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
    let agent_list = ok(ord_command(&ord, &["agent", "list", "--json"]));
    let list_json = stdout(&agent_list);
    assert!(list_json.contains("\"runs\":["), "{list_json}");
    ok(ord_command(&ord, &["verify"]));
}

#[test]
fn stale_workspace_is_detected_and_recovered_with_update_stale() {
    let ord = OrdHarness::new("ws-stale");
    ok(ord_command(&ord, &["init", "--no-git"]));

    fs::write(ord.work().join("file.txt"), b"v1\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "v1"]));

    let ws2 = ord.work().parent().unwrap().join("ws-stale-2");
    ok(ord_command(
        &ord,
        &["workspace", "add", ws2.to_str().unwrap(), "--name", "ws2"],
    ));

    // Edit in ws2 and snapshot via status (or save a commit in ws2).
    fs::write(ws2.join("ws2.txt"), b"feature\n").unwrap();
    ok(ord_in(&ord, &ws2, &["save", "-m", "ws2 feature"]));

    // Advance default to v2.
    fs::write(ord.work().join("file.txt"), b"v2\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "v2"]));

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
    ok(ord_command(
        &ord,
        &["rebase", "-s", &ws2_feature_rev, "-d", "@-"],
    ));

    // Running a writing command in ws2 detects the stale working copy.
    let stale_out = run_ord_in(&ord, &ws2, &["save", "-m", "should fail"]);
    assert!(!stale_out.status.success());
    assert!(
        stderr(&stale_out).contains("update-stale"),
        "{}",
        stderr(&stale_out)
    );

    // Running `ord workspace update-stale` brings ws2 up to date.
    let update_out = ok(ord_in(&ord, &ws2, &["workspace", "update-stale"]));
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

    ok(ord_command(&ord, &["verify"]));
}

#[test]
fn colocated_linked_git_worktree_creation_attachment_and_sync() {
    let ord = colocated_repo("ws-colocated");
    fs::write(ord.work().join("README.md"), b"initial\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "initial"]));

    // 1. `ord workspace add` creates a linked Git worktree automatically.
    let wt1 = ord.work().parent().unwrap().join("wt1");
    let add_out = ok(ord_command(
        &ord,
        &[
            "workspace",
            "add",
            wt1.to_str().unwrap(),
            "--name",
            "wt1",
            "--json",
        ],
    ));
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
    ok(ord_in(&ord, &wt1, &["save", "-m", "wt1 commit"]));
    ok(ord_in(&ord, &wt1, &["git", "sync"]));

    // 2. Attach an already-existing linked Git worktree.
    let wt2 = ord.work().parent().unwrap().join("wt2");
    git_ok(
        &ord,
        &["worktree", "add", "--detach", wt2.to_str().unwrap(), "HEAD"],
    );
    ok(ord_command(
        &ord,
        &["workspace", "add", wt2.to_str().unwrap(), "--name", "wt2"],
    ));
    assert!(wt2.join(".ord/workspace").is_file());

    ok(ord_command(&ord, &["verify"]));
}

#[test]
fn workspace_add_rolls_back_atomically_on_failure() {
    let ord = OrdHarness::new("ws-atomic");
    ok(ord_command(&ord, &["init", "--no-git"]));
    fs::write(ord.work().join("a.txt"), b"a\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "init"]));

    // Target path is a regular file, not a directory.
    let blocking_file = ord.work().parent().unwrap().join("not-a-dir");
    fs::write(&blocking_file, b"file").unwrap();

    let out = run_ord_in(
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
    let list_out = ok(ord_command(&ord, &["workspace", "list"]));
    assert!(
        !stdout(&list_out).contains("broken"),
        "{}",
        stdout(&list_out)
    );
    ok(ord_command(&ord, &["verify"]));
}

#[cfg(unix)]
#[test]
fn workspace_add_and_rollback_succeed_with_ord_git_and_nonexistent_path() {
    use std::os::unix::fs::PermissionsExt;

    let git_exe = pqvcs_cli_git::git::binary::find_on_path()
        .expect("real git binary must be on PATH for integration tests");

    let ord = colocated_repo("ws-ord-git-isolated");
    fs::write(ord.work().join("README.md"), b"initial\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "initial"]));

    // 1. `ord workspace add` succeeds when ORD_GIT is set and PATH=/nonexistent.
    let wt1 = ord.work().parent().unwrap().join("wt-ord-git");
    let mut add_cmd = ord_command(
        &ord,
        &[
            "workspace",
            "add",
            wt1.to_str().unwrap(),
            "--name",
            "wt-ord-git",
            "--json",
        ],
    );
    add_cmd.env("ORD_GIT", &git_exe).env("PATH", "/nonexistent");
    let add_out = add_cmd.output().unwrap();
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
    let mut rollback_cmd = ord_command(
        &ord,
        &[
            "workspace",
            "add",
            wt_rollback.to_str().unwrap(),
            "--name",
            "wt-rollback",
        ],
    );
    rollback_cmd
        .env("ORD_GIT", &git_exe)
        .env("PATH", "/nonexistent");
    let rollback_out = rollback_cmd.output().unwrap();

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

#[cfg(unix)]
#[test]
fn workspace_add_suppresses_post_checkout_hook_and_scrubs_env() {
    use std::os::unix::fs::PermissionsExt;

    let git_exe = pqvcs_cli_git::git::binary::find_on_path()
        .expect("real git binary must be on PATH for integration tests");

    let ord = colocated_repo("ws-hook-and-env");
    fs::write(ord.work().join("README.md"), b"initial\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "initial"]));

    // Install a repository post-checkout hook that writes a marker file if executed.
    let hook_marker = ord
        .work()
        .parent()
        .unwrap()
        .join("post-checkout-ran.marker");
    let hook_path = ord.work().join(".git/hooks/post-checkout");
    fs::create_dir_all(hook_path.parent().unwrap()).unwrap();
    fs::write(
        &hook_path,
        format!("#!/bin/sh\necho ran > '{}'\n", hook_marker.display()),
    )
    .unwrap();
    fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755)).unwrap();

    // Create a wrapper ORD_GIT script that checks for leaked environment variables
    // on every Git invocation and forwards to the real Git binary.
    let leak_log = ord.work().parent().unwrap().join("env-leaks.log");
    let wrapper = ord.work().parent().unwrap().join("git-env-check.sh");
    fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\n\
             if [ -n \"${{ORD_AGENT_KEY+x}}\" ]; then echo \"LEAK:ORD_AGENT_KEY=$ORD_AGENT_KEY\" >> '{}'; fi\n\
             if [ -n \"${{GIT_DIR+x}}\" ]; then echo \"LEAK:GIT_DIR=$GIT_DIR\" >> '{}'; fi\n\
             if [ -n \"${{GIT_CONFIG_PARAMETERS+x}}\" ]; then echo \"LEAK:GIT_CONFIG_PARAMETERS=$GIT_CONFIG_PARAMETERS\" >> '{}'; fi\n\
             exec '{}' \"$@\"\n",
            leak_log.display(),
            leak_log.display(),
            leak_log.display(),
            git_exe.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();

    let wt = ord.work().parent().unwrap().join("wt-clean-env");
    let ord_exe = pqvcs_cli_test_support::binary();
    let mut cmd = ord_command(
        &ord,
        &[
            "agent",
            "--",
            ord_exe.to_str().unwrap(),
            "workspace",
            "add",
            wt.to_str().unwrap(),
            "--name",
            "wt-env",
        ],
    );
    cmd.env("ORD_GIT", &wrapper)
        .env("GIT_DIR", "/nonexistent/hostile-git-dir")
        .env(
            "GIT_CONFIG_PARAMETERS",
            format!("'core.hooksPath={}'", hook_path.parent().unwrap().display()),
        );
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "ord workspace add failed under ord agent with hostile ambient env:\nstdout: {}\nstderr: {}",
        stdout(&out),
        stderr(&out)
    );
    assert!(
        !hook_marker.exists(),
        "post-checkout hook must not execute during ord workspace add"
    );
    assert!(
        !leak_log.exists(),
        "ambient secrets or Git overrides leaked into Git subprocess: {}",
        fs::read_to_string(&leak_log).unwrap_or_default()
    );
    assert_eq!(
        fs::read_to_string(wt.join("README.md")).unwrap(),
        "initial\n"
    );
    ok(ord_command(&ord, &["verify"]));
}

#[cfg(unix)]
#[test]
fn workspace_add_rejects_unsupported_ord_git_binary() {
    use std::os::unix::fs::PermissionsExt;

    let ord = colocated_repo("ws-old-git");
    fs::write(ord.work().join("README.md"), b"initial\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "initial"]));

    let fake_old_git = ord.work().parent().unwrap().join("fake-old-git.sh");
    fs::write(&fake_old_git, "#!/bin/sh\necho 'git version 2.30.0'\n").unwrap();
    fs::set_permissions(&fake_old_git, fs::Permissions::from_mode(0o755)).unwrap();

    let wt = ord.work().parent().unwrap().join("wt-old-git");
    let mut cmd = ord_command(
        &ord,
        &[
            "workspace",
            "add",
            wt.to_str().unwrap(),
            "--name",
            "wt-old-git",
        ],
    );
    cmd.env("ORD_GIT", &fake_old_git);
    let out = cmd.output().unwrap();
    assert!(
        !out.status.success(),
        "ord workspace add must reject Git older than 2.34:\nstdout: {}\nstderr: {}",
        stdout(&out),
        stderr(&out)
    );
    assert!(
        !wt.exists(),
        "failed workspace add must not leave behind worktree directory"
    );
    let list_out = ok(ord_command(&ord, &["workspace", "list"]));
    assert!(
        !stdout(&list_out).contains("wt-old-git"),
        "{}",
        stdout(&list_out)
    );
}

#[test]
fn workspace_add_unmapped_revision_materializes_target_tree_and_syncs_with_git() {
    let ord = colocated_repo("ws-unmapped");
    fs::write(ord.work().join("file.txt"), b"v1-head\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "v1"]));

    // Edit files in the primary working copy without `ord save` so `@` is an
    // unmapped Ord revision whose tree differs from primary Git `HEAD`.
    fs::write(ord.work().join("file.txt"), b"unmapped-edit\n").unwrap();
    fs::write(ord.work().join("extra.txt"), b"from-at\n").unwrap();

    let wt = ord.work().parent().unwrap().join("wt-unmapped");
    let add_out = ok(ord_command(
        &ord,
        &[
            "workspace",
            "add",
            wt.to_str().unwrap(),
            "--name",
            "wt-unmapped",
            "-r",
            "@",
            "--json",
        ],
    ));
    assert!(
        stdout(&add_out).contains("\"git_worktree\":true"),
        "{}",
        stdout(&add_out)
    );
    assert!(
        wt.join(".git").is_file(),
        "linked worktree .git must remain a gitfile"
    );
    assert_eq!(
        fs::read_to_string(wt.join("file.txt")).unwrap(),
        "unmapped-edit\n",
        "unmapped colocated workspace must materialize new_tree rather than primary HEAD"
    );
    assert_eq!(
        fs::read_to_string(wt.join("extra.txt")).unwrap(),
        "from-at\n"
    );

    // Working and syncing with Git inside the new workspace must remain compatible.
    fs::write(wt.join("wt_new.txt"), b"from wt\n").unwrap();
    ok(ord_in(&ord, &wt, &["save", "-m", "from unmapped wt"]));
    ok(ord_in(&ord, &wt, &["git", "sync"]));
    ok(ord_command(&ord, &["verify"]));
}

#[test]
fn workspace_add_attached_worktree_syncs_target_tree_and_rescues_local_edits() {
    let ord = colocated_repo("ws-attach-sync");
    fs::write(ord.work().join("shared.txt"), b"same\n").unwrap();
    fs::write(ord.work().join("file.txt"), b"v1\n").unwrap();
    fs::write(ord.work().join("only_v1.txt"), b"old\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "v1"]));

    // Create a linked Git worktree at v1 before primary advances to v2.
    let wt = ord.work().parent().unwrap().join("wt-attach");
    git_ok(
        &ord,
        &["worktree", "add", "--detach", wt.to_str().unwrap(), "HEAD"],
    );

    // Advance primary repo to v2.
    fs::write(ord.work().join("file.txt"), b"v2\n").unwrap();
    fs::remove_file(ord.work().join("only_v1.txt")).unwrap();
    fs::write(ord.work().join("only_v2.txt"), b"new\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "v2"]));

    // Make uncommitted local edits in the linked worktree before attaching.
    fs::write(wt.join("file.txt"), b"local-edit-file\n").unwrap();
    fs::write(wt.join("shared.txt"), b"local-edit-shared\n").unwrap();
    fs::write(wt.join("only_v1.txt"), b"local-edit-removed\n").unwrap();

    // Attach the existing linked worktree targeting primary's `@-` (v2).
    ok(ord_command(
        &ord,
        &[
            "workspace",
            "add",
            wt.to_str().unwrap(),
            "--name",
            "wt-attach",
        ],
    ));

    // Disk contents must now match v2's tree, and `.git` gitfile must remain intact.
    assert!(
        wt.join(".git").is_file(),
        "linked worktree .git must remain a gitfile"
    );
    assert!(wt.join(".ord/workspace").is_file());
    assert_eq!(fs::read_to_string(wt.join("file.txt")).unwrap(), "v2\n");
    assert_eq!(fs::read_to_string(wt.join("shared.txt")).unwrap(), "same\n");
    assert_eq!(fs::read_to_string(wt.join("only_v2.txt")).unwrap(), "new\n");
    assert!(
        !wt.join("only_v1.txt").exists(),
        "file absent from target tree must be removed when syncing attached worktree"
    );

    // Verify all uncommitted local edits were rescued into Ord before checkout updated them.
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let mut rescued_blobs: Vec<Vec<u8>> = Vec::new();
    for op in idx.ops() {
        if op.op_type == pqvcs_kernel::record::op_type::RESCUE {
            for rev in &op.created {
                let change =
                    pqvcs_kernel::history::Change::decode(&repo.store().get(rev).unwrap()).unwrap();
                let tree =
                    pqvcs_kernel::history::Tree::decode(&repo.store().get(&change.tree).unwrap())
                        .unwrap();
                for entry in tree.entries() {
                    if let Ok(bytes) = pqvcs_kernel::chunk::read_file(repo.store(), &entry.target) {
                        rescued_blobs.push(bytes);
                    }
                }
            }
        }
    }
    assert!(
        rescued_blobs.iter().any(|b| b == b"local-edit-file\n"),
        "expected local-edit-file to be rescued"
    );
    assert!(
        rescued_blobs.iter().any(|b| b == b"local-edit-shared\n"),
        "expected local-edit-shared to be rescued"
    );
    assert!(
        rescued_blobs.iter().any(|b| b == b"local-edit-removed\n"),
        "expected local-edit-removed to be rescued"
    );

    ok(ord_command(&ord, &["verify"]));
}

#[test]
fn secondary_workspace_switch_and_restore_isolate_wc_state_journal() {
    let ord = OrdHarness::new("ws-secondary-journal-isolation");
    ok(ord_command(&ord, &["init", "--no-git"]));
    for i in 0..60usize {
        fs::write(
            ord.work().join(format!("f{i:03}.txt")),
            format!("v1-{i:03}\n"),
        )
        .unwrap();
    }
    ok(ord_command(&ord, &["save", "-m", "v1"]));
    ok(ord_command(&ord, &["switch", "-c", "v2"]));
    fs::write(ord.work().join("f000.txt"), b"v2-000\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "v2"]));
    ok(ord_command(&ord, &["switch", "main"]));

    let ws2 = ord.work().parent().unwrap().join("ws2-journal");
    ok(ord_command(
        &ord,
        &["workspace", "add", ws2.to_str().unwrap(), "--name", "ws2"],
    ));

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
    let mut sw_cmd = ord_command(&ord, &["switch", "v2"]);
    sw_cmd.current_dir(&ws2);
    ok(sw_cmd);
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
    let mut rs_cmd = ord_command(&ord, &["restore", "f000.txt"]);
    rs_cmd.current_dir(&ws2);
    ok(rs_cmd);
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
    ok(ord_command(&ord, &["verify"]));
}
