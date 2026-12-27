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

#[test]
fn colocated_multi_workspace_no_drift_git_checkout_undo_redo_and_forget_pruning() {
    let ord = colocated_repo("ws-git-sync-v2");
    fs::write(ord.work().join("base.txt"), b"base\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "base"]));

    // Single-workspace colocated repo must continue encoding GitSyncRecord as v1.
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let sync_id = idx.git_syncs().last().expect("expected initial sync");
        let raw = repo.store().get(sync_id).unwrap();
        let tag = b"pqvcs/gitsync/v1";
        assert!(
            raw.windows(tag.len()).any(|w| w == tag),
            "expected pqvcs/gitsync/v1 for single-workspace repo"
        );
    }

    // Create two additional branches (`feature` and `other`) from base, then
    // return primary (`default`) to `main`.
    ok(ord_command(&ord, &["branch", "create", "feature"]));
    ok(ord_command(&ord, &["checkout", "feature"]));
    fs::write(ord.work().join("feature.txt"), b"feature\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "feature commit"]));

    ok(ord_command(&ord, &["checkout", "main"]));
    ok(ord_command(&ord, &["branch", "create", "other"]));
    ok(ord_command(&ord, &["checkout", "other"]));
    fs::write(ord.work().join("other.txt"), b"other\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "other commit"]));

    ok(ord_command(&ord, &["checkout", "main"]));
    ok(ord_command(&ord, &["git", "sync"]));

    // Add a secondary linked Git worktree workspace and put it on `feature`.
    let wt1 = ord.work().parent().unwrap().join("wt-worker");
    ok(ord_command(
        &ord,
        &[
            "workspace",
            "add",
            wt1.to_str().unwrap(),
            "--name",
            "worker",
        ],
    ));
    ok(ord_in(&ord, &wt1, &["checkout", "feature"]));
    ok(ord_in(&ord, &wt1, &["git", "sync"]));

    // Multi-workspace sync record must encode as pqvcs/gitsync/v2 and record
    // both `default` (main) and `worker` (feature).
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let sync_id = idx.git_syncs().last().expect("expected v2 sync");
        let raw = repo.store().get(sync_id).unwrap();
        let tag = b"pqvcs/gitsync/v2";
        assert!(
            raw.windows(tag.len()).any(|w| w == tag),
            "expected pqvcs/gitsync/v2 after syncing secondary workspace"
        );
        let sync = pqvcs_kernel::git::GitSyncRecord::decode(&raw).unwrap();
        assert_eq!(
            sync.head_for_workspace(b"default"),
            Some(&pqvcs_kernel::git::HeadState::Attached(
                b"refs/heads/main".to_vec()
            ))
        );
        assert_eq!(
            sync.head_for_workspace(b"worker"),
            Some(&pqvcs_kernel::git::HeadState::Attached(
                b"refs/heads/feature".to_vec()
            ))
        );
    }

    // Alternating read-only and sync commands across primary and secondary
    // workspaces on distinct branches must report zero pending import and zero
    // drift warnings.
    for _ in 0..2 {
        let primary_status = ok(ord_command(&ord, &["status"]));
        assert!(
            !stderr(&primary_status).contains("drift")
                && !stderr(&primary_status).contains("out of sync")
                && !stderr(&primary_status).contains("git sync"),
            "unexpected primary drift warning: {}",
            stderr(&primary_status)
        );
        let worker_status = ok(ord_in(&ord, &wt1, &["status"]));
        assert!(
            !stderr(&worker_status).contains("drift")
                && !stderr(&worker_status).contains("out of sync")
                && !stderr(&worker_status).contains("git sync"),
            "unexpected worker drift warning: {}",
            stderr(&worker_status)
        );
        {
            let primary_repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
            let (primary_idx, _) = OpIndex::open_read_only(&primary_repo).unwrap();
            assert!(
                !pqvcs_cli_git::git::import::has_pending_import(&primary_repo, &primary_idx)
                    .unwrap(),
                "primary should not have pending import"
            );
            let worker_repo = Repo::open(&wt1, LockMode::Read).unwrap();
            let (worker_idx, _) = OpIndex::open_read_only(&worker_repo).unwrap();
            assert!(
                !pqvcs_cli_git::git::import::has_pending_import(&worker_repo, &worker_idx).unwrap(),
                "worker should not have pending import"
            );
        }
    }

    // Run `git checkout other` directly in `wt1` after primary sync. Running
    // `ord git sync` in `wt1` must move `wt1`'s working copy to `other` without
    // creating any `ord/parked/HEAD-*` branches.
    let mut git_checkout = std::process::Command::new("git");
    git_checkout.current_dir(&wt1).args(["checkout", "other"]);
    let checkout_out = git_checkout.output().unwrap();
    assert!(
        checkout_out.status.success(),
        "git checkout other in wt1 failed: {}",
        stderr(&checkout_out)
    );
    let sync_wt1 = ok(ord_in(&ord, &wt1, &["git", "sync"]));
    assert!(
        !stderr(&sync_wt1).contains("ord/parked/HEAD"),
        "unexpected parked HEAD warning: {}",
        stderr(&sync_wt1)
    );
    assert_eq!(
        fs::read_to_string(wt1.join("other.txt")).unwrap(),
        "other\n"
    );
    let branches = ok(ord_command(&ord, &["branch", "list"]));
    assert!(
        !stdout(&branches).contains("ord/parked/HEAD"),
        "unexpected parked HEAD branch in:\n{}",
        stdout(&branches)
    );

    // Primary must still have zero pending import after secondary moved.
    {
        let primary_repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (primary_idx, _) = OpIndex::open_read_only(&primary_repo).unwrap();
        assert!(
            !pqvcs_cli_git::git::import::has_pending_import(&primary_repo, &primary_idx).unwrap(),
            "primary should still have no pending import after secondary checkout"
        );
    }

    // `ord verify` must accept mixed v1 and v2 GitSyncRecords.
    ok(ord_command(&ord, &["verify"]));

    // `ord undo` and `ord redo` in `wt1` must restore per-workspace sync HEAD
    // from the oplog without corrupting the primary workspace HEAD.
    ok(ord_in(&ord, &wt1, &["undo"]));
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let sync_id = idx.git_syncs().last().expect("expected sync after undo");
        let sync =
            pqvcs_kernel::git::GitSyncRecord::decode(&repo.store().get(sync_id).unwrap()).unwrap();
        assert_eq!(
            sync.head_for_workspace(b"default"),
            Some(&pqvcs_kernel::git::HeadState::Attached(
                b"refs/heads/main".to_vec()
            ))
        );
        assert_eq!(
            sync.head_for_workspace(b"worker"),
            Some(&pqvcs_kernel::git::HeadState::Attached(
                b"refs/heads/feature".to_vec()
            ))
        );
    }
    ok(ord_in(&ord, &wt1, &["redo"]));
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let sync_id = idx.git_syncs().last().expect("expected sync after redo");
        let sync =
            pqvcs_kernel::git::GitSyncRecord::decode(&repo.store().get(sync_id).unwrap()).unwrap();
        assert_eq!(
            sync.head_for_workspace(b"default"),
            Some(&pqvcs_kernel::git::HeadState::Attached(
                b"refs/heads/main".to_vec()
            ))
        );
        assert_eq!(
            sync.head_for_workspace(b"worker"),
            Some(&pqvcs_kernel::git::HeadState::Attached(
                b"refs/heads/other".to_vec()
            ))
        );
    }

    // Forgetting `worker` and running a subsequent sync in primary must prune
    // `worker` from the sync record and return to pqvcs/gitsync/v1.
    ok(ord_command(&ord, &["workspace", "forget", "worker"]));
    fs::write(ord.work().join("after_forget.txt"), b"done\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "after forget"]));
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let sync_id = idx.git_syncs().last().expect("expected sync after forget");
        let raw = repo.store().get(sync_id).unwrap();
        let tag = b"pqvcs/gitsync/v1";
        assert!(
            raw.windows(tag.len()).any(|w| w == tag),
            "expected pqvcs/gitsync/v1 after forgetting last secondary workspace"
        );
        let sync = pqvcs_kernel::git::GitSyncRecord::decode(&raw).unwrap();
        assert!(sync.workspace_heads().is_empty());
        assert_eq!(sync.head_for_workspace(b"worker"), None);
    }

    ok(ord_command(&ord, &["verify"]));
}

#[test]
fn colocated_multi_workspace_isolates_skip_worktree_and_last_index_state() {
    let ord = colocated_repo("ws-local-git-state");
    fs::write(ord.work().join("a.txt"), b"a\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "init"]));

    let wt1 = ord.work().parent().unwrap().join("wt-state");
    ok(ord_command(
        &ord,
        &[
            "workspace",
            "add",
            wt1.to_str().unwrap(),
            "--name",
            "worker",
        ],
    ));

    // Save in secondary workspace so its index reset runs and writes
    // `last-index-state` under `wt1/.ord/git/`.
    fs::write(wt1.join("b.txt"), b"b\n").unwrap();
    ok(ord_in(&ord, &wt1, &["save", "-m", "worker save"]));
    assert!(
        wt1.join(".ord/git/last-index-state").is_file(),
        "expected per-workspace last-index-state under secondary .ord/git/"
    );
    assert!(
        ord.work().join(".ord/git/last-index-state").is_file(),
        "expected primary last-index-state under primary .ord/git/"
    );
    assert_ne!(
        fs::read(wt1.join(".ord/git/last-index-state")).unwrap(),
        fs::read(ord.work().join(".ord/git/last-index-state")).unwrap(),
        "primary and secondary last-index-state should be isolated"
    );

    // Verify skip-worktree marks are stored under each workspace's `.ord/git/`
    // and never bleed across workspaces.
    let primary_repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let worker_repo = Repo::open(&wt1, LockMode::Read).unwrap();
    let primary_git = pqvcs_cli_git::git::binary::Git::find(primary_repo.root()).unwrap();
    let worker_git = pqvcs_cli_git::git::binary::Git::find(worker_repo.root()).unwrap();
    pqvcs_cli_git::git::index::mark_skip_worktree(
        &primary_git,
        &primary_repo,
        &[b"a.txt".to_vec()],
        &[],
    )
    .unwrap();
    pqvcs_cli_git::git::index::mark_skip_worktree(
        &worker_git,
        &worker_repo,
        &[b"b.txt".to_vec()],
        &[],
    )
    .unwrap();

    assert!(ord.work().join(".ord/git/skip-worktree").is_file());
    assert!(wt1.join(".ord/git/skip-worktree").is_file());
    let primary_marked = pqvcs_cli_git::git::index::bridge_marked(&primary_repo).unwrap();
    let worker_marked = pqvcs_cli_git::git::index::bridge_marked(&worker_repo).unwrap();
    assert!(
        primary_marked.contains(b"a.txt".as_slice())
            && !primary_marked.contains(b"b.txt".as_slice()),
        "primary skip-worktree should contain only a.txt: {primary_marked:?}"
    );
    assert!(
        worker_marked.contains(b"b.txt".as_slice()) && !worker_marked.contains(b"a.txt".as_slice()),
        "worker skip-worktree should contain only b.txt: {worker_marked:?}"
    );
}

#[test]
fn colocated_multi_workspace_worktree_config_cache_isolation_and_read_only_safety() {
    let ord = colocated_repo("ws-worktree-config-cache");
    fs::write(ord.work().join("file.txt"), b"hello\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "init"]));

    // Enable per-worktree Git configuration.
    git_ok(&ord, &["config", "extensions.worktreeConfig", "true"]);
    git_ok(&ord, &["config", "--worktree", "core.autocrlf", "false"]);

    let wt1 = ord.work().parent().unwrap().join("wt-cfg");
    ok(ord_command(
        &ord,
        &[
            "workspace",
            "add",
            wt1.to_str().unwrap(),
            "--name",
            "cfg-worker",
        ],
    ));
    let wt_cfg_out = std::process::Command::new("git")
        .current_dir(&wt1)
        .args(["config", "--worktree", "core.autocrlf", "input"])
        .output()
        .unwrap();
    assert!(
        wt_cfg_out.status.success(),
        "git config --worktree failed: {}",
        stderr(&wt_cfg_out)
    );

    // Ensure `wt1/.ord/git` does not exist before read-only checks.
    let wt1_ord_git = wt1.join(".ord/git");
    if wt1_ord_git.exists() {
        fs::remove_dir_all(&wt1_ord_git).unwrap();
    }

    let primary_repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let worker_repo = Repo::open(&wt1, LockMode::Read).unwrap();

    // Read-only config discovery must not create `wt1/.ord/git/` and must
    // observe each worktree's own `config.worktree` override.
    let ro_worker = match pqvcs_cli_git::git::config::find_and_read_read_only(&worker_repo).unwrap()
    {
        pqvcs_cli_git::git::config::FoundGitConfig::Ready(_, cfg) => *cfg,
        pqvcs_cli_git::git::config::FoundGitConfig::Unavailable(reason) => {
            panic!("git unavailable: {}", reason.0)
        }
    };
    assert!(
        !wt1_ord_git.exists(),
        "read-only config discovery must not create secondary .ord/git/"
    );
    assert!(matches!(
        ro_worker.autocrlf,
        pqvcs_cli_git::git::config::AutoCrlf::Input
    ));

    // Write-capable config discovery writes isolated caches under each
    // workspace's `.ord/git/config-cache`.
    let primary_cfg = match pqvcs_cli_git::git::config::find_and_read(&primary_repo).unwrap() {
        pqvcs_cli_git::git::config::FoundGitConfig::Ready(_, cfg) => *cfg,
        pqvcs_cli_git::git::config::FoundGitConfig::Unavailable(reason) => {
            panic!("git unavailable: {}", reason.0)
        }
    };
    let worker_cfg = match pqvcs_cli_git::git::config::find_and_read(&worker_repo).unwrap() {
        pqvcs_cli_git::git::config::FoundGitConfig::Ready(_, cfg) => *cfg,
        pqvcs_cli_git::git::config::FoundGitConfig::Unavailable(reason) => {
            panic!("git unavailable: {}", reason.0)
        }
    };
    assert!(ord.work().join(".ord/git/config-cache").is_file());
    assert!(wt1.join(".ord/git/config-cache").is_file());
    assert!(matches!(
        primary_cfg.autocrlf,
        pqvcs_cli_git::git::config::AutoCrlf::False
    ));
    assert!(matches!(
        worker_cfg.autocrlf,
        pqvcs_cli_git::git::config::AutoCrlf::Input
    ));

    // Updating `config.worktree` in `wt1` must invalidate `wt1`'s cache
    // without affecting primary's cached value.
    let wt_cfg_update = std::process::Command::new("git")
        .current_dir(&wt1)
        .args(["config", "--worktree", "core.autocrlf", "true"])
        .output()
        .unwrap();
    assert!(wt_cfg_update.status.success());

    let primary_cfg_2 = match pqvcs_cli_git::git::config::find_and_read(&primary_repo).unwrap() {
        pqvcs_cli_git::git::config::FoundGitConfig::Ready(_, cfg) => *cfg,
        pqvcs_cli_git::git::config::FoundGitConfig::Unavailable(reason) => {
            panic!("git unavailable: {}", reason.0)
        }
    };
    let worker_cfg_2 = match pqvcs_cli_git::git::config::find_and_read(&worker_repo).unwrap() {
        pqvcs_cli_git::git::config::FoundGitConfig::Ready(_, cfg) => *cfg,
        pqvcs_cli_git::git::config::FoundGitConfig::Unavailable(reason) => {
            panic!("git unavailable: {}", reason.0)
        }
    };
    assert!(matches!(
        primary_cfg_2.autocrlf,
        pqvcs_cli_git::git::config::AutoCrlf::False
    ));
    assert!(matches!(
        worker_cfg_2.autocrlf,
        pqvcs_cli_git::git::config::AutoCrlf::True
    ));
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
