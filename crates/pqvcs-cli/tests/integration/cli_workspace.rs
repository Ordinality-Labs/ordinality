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
            "sleep 0.2; echo from-default > default_file.txt",
        ],
    );
    let mut cmd2 = ord_in(
        &ord,
        &dir2,
        &[
            "agent",
            "--",
            "sh",
            "-c",
            "sleep 0.2; echo from-agent2 > agent2_file.txt",
        ],
    );

    let t1 = thread::spawn(move || cmd1.output().unwrap());
    let t2 = thread::spawn(move || cmd2.output().unwrap());

    let out1 = t1.join().unwrap();
    let out2 = t2.join().unwrap();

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

fn current_view(ord: &OrdHarness) -> pqvcs_kernel::history::View {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let view_id = idx.current_view().unwrap();
    pqvcs_kernel::history::View::decode(&repo.store().get(view_id).unwrap()).unwrap()
}

fn assert_secondary_workspaces_present(view: &pqvcs_kernel::history::View, expected: &[&[u8]]) {
    let names: Vec<&[u8]> = view
        .workspaces()
        .iter()
        .map(|(n, _)| n.as_slice())
        .collect();
    assert_eq!(
        names, expected,
        "secondary workspace registrations changed unexpectedly"
    );
}

#[test]
fn secondary_workspace_reshape_and_duplicate_preserve_workspaces_and_isolate_default() {
    let ord = OrdHarness::new("ws-reshape-all");
    ok(ord_command(&ord, &["init", "--no-git"]));

    fs::write(ord.work().join("base.txt"), b"base\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "base"]));

    let ws_worker = ord.work().parent().unwrap().join("ws-worker");
    let ws_observer = ord.work().parent().unwrap().join("ws-observer");
    ok(ord_command(
        &ord,
        &[
            "workspace",
            "add",
            ws_worker.to_str().unwrap(),
            "--name",
            "worker",
        ],
    ));
    ok(ord_command(
        &ord,
        &[
            "workspace",
            "add",
            ws_observer.to_str().unwrap(),
            "--name",
            "observer",
        ],
    ));

    // Give default its own unique uncommitted file and snapshot via status.
    fs::write(ord.work().join("default_only.txt"), b"default data\n").unwrap();
    ok(ord_command(&ord, &["status"]));
    let default_rev_before = current_view(&ord).default_working_copy().clone();
    let observer_rev_before = current_view(&ord).workspace(b"observer").unwrap().clone();

    // Create changes in worker across two files.
    fs::write(ws_worker.join("a.txt"), b"alpha\n").unwrap();
    fs::write(ws_worker.join("b.txt"), b"beta\n").unwrap();
    ok(ord_in(&ord, &ws_worker, &["status"]));

    // 1. describe in worker.
    ok(ord_in(
        &ord,
        &ws_worker,
        &["describe", "-m", "worker changes"],
    ));
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"observer", b"worker"]);
    assert_eq!(v.default_working_copy(), &default_rev_before);
    assert_eq!(v.workspace(b"observer"), Some(&observer_rev_before));
    assert_eq!(
        fs::read_to_string(ord.work().join("default_only.txt")).unwrap(),
        "default data\n"
    );

    // 2. split in worker.
    ok(ord_in(
        &ord,
        &ws_worker,
        &["split", "-m", "first half", "a.txt"],
    ));
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"observer", b"worker"]);
    assert_eq!(v.default_working_copy(), &default_rev_before);
    assert_eq!(v.workspace(b"observer"), Some(&observer_rev_before));
    assert!(ws_worker.join("a.txt").exists());
    assert!(ws_worker.join("b.txt").exists());

    // 3. squash in worker (squash @ into @-).
    ok(ord_in(&ord, &ws_worker, &["squash", "-m", "squashed"]));
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"observer", b"worker"]);
    assert_eq!(v.default_working_copy(), &default_rev_before);
    assert_eq!(v.workspace(b"observer"), Some(&observer_rev_before));

    // 4. duplicate in worker (duplicate @-).
    let dup_out = ok(ord_in(&ord, &ws_worker, &["duplicate", "@-"]));
    assert!(
        stdout(&dup_out).contains("duplicated"),
        "{}",
        stdout(&dup_out)
    );
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"observer", b"worker"]);
    assert_eq!(v.default_working_copy(), &default_rev_before);
    assert_eq!(v.workspace(b"observer"), Some(&observer_rev_before));

    // 5. abandon in worker (abandon @).
    let worker_before_abandon = v.workspace(b"worker").unwrap().clone();
    ok(ord_in(&ord, &ws_worker, &["abandon"]));
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"observer", b"worker"]);
    assert_eq!(v.default_working_copy(), &default_rev_before);
    assert_eq!(v.workspace(b"observer"), Some(&observer_rev_before));
    assert_ne!(v.workspace(b"worker"), Some(&worker_before_abandon));
    assert_eq!(
        fs::read_to_string(ord.work().join("default_only.txt")).unwrap(),
        "default data\n"
    );
}

#[test]
fn secondary_workspace_shelve_stash_and_apply_isolate_default() {
    let ord = OrdHarness::new("ws-shelve-stash-apply");
    ok(ord_command(&ord, &["init", "--no-git"]));

    fs::write(ord.work().join("shared.txt"), b"line1\nline2\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "base"]));

    let ws_worker = ord.work().parent().unwrap().join("ws-worker");
    let ws_observer = ord.work().parent().unwrap().join("ws-observer");
    ok(ord_command(
        &ord,
        &[
            "workspace",
            "add",
            ws_worker.to_str().unwrap(),
            "--name",
            "worker",
        ],
    ));
    ok(ord_command(
        &ord,
        &[
            "workspace",
            "add",
            ws_observer.to_str().unwrap(),
            "--name",
            "observer",
        ],
    ));

    // Dirty default working copy so any wrong-workspace checkout or predecessor shows up.
    fs::write(ord.work().join("default_dirty.txt"), b"stay untouched\n").unwrap();
    ok(ord_command(&ord, &["status"]));
    let default_rev_before = current_view(&ord).default_working_copy().clone();

    // 1. shelve push & pop in worker.
    fs::write(ws_worker.join("worker_file.txt"), b"shelved\n").unwrap();
    ok(ord_in(&ord, &ws_worker, &["shelve", "push", "s1"]));
    assert!(!ws_worker.join("worker_file.txt").exists());
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"observer", b"worker"]);
    assert_eq!(v.default_working_copy(), &default_rev_before);
    assert_eq!(
        fs::read_to_string(ord.work().join("default_dirty.txt")).unwrap(),
        "stay untouched\n"
    );

    ok(ord_in(&ord, &ws_worker, &["shelve", "pop", "s1"]));
    assert_eq!(
        fs::read_to_string(ws_worker.join("worker_file.txt")).unwrap(),
        "shelved\n"
    );
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"observer", b"worker"]);
    assert_eq!(v.default_working_copy(), &default_rev_before);

    // 2. stash push & pop in worker.
    ok(ord_in(&ord, &ws_worker, &["stash", "push", "-m", "wip"]));
    assert!(!ws_worker.join("worker_file.txt").exists());
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"observer", b"worker"]);
    assert_eq!(v.default_working_copy(), &default_rev_before);
    assert_eq!(
        fs::read_to_string(ord.work().join("default_dirty.txt")).unwrap(),
        "stay untouched\n"
    );

    ok(ord_in(&ord, &ws_worker, &["stash", "pop"]));
    assert_eq!(
        fs::read_to_string(ws_worker.join("worker_file.txt")).unwrap(),
        "shelved\n"
    );
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"observer", b"worker"]);
    assert_eq!(v.default_working_copy(), &default_rev_before);

    // 3. apply (both plain and --save) in worker.
    let patch_path = ord.work().parent().unwrap().join("worker.patch");
    fs::write(
        &patch_path,
        "--- a/shared.txt\n+++ b/shared.txt\n@@ -1,2 +1,2 @@\n line1\n-line2\n+line2-patched\n",
    )
    .unwrap();
    ok(ord_in(
        &ord,
        &ws_worker,
        &["apply", patch_path.to_str().unwrap()],
    ));
    assert_eq!(
        fs::read_to_string(ws_worker.join("shared.txt")).unwrap(),
        "line1\nline2-patched\n"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("shared.txt")).unwrap(),
        "line1\nline2\n"
    );
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"observer", b"worker"]);
    assert_eq!(v.default_working_copy(), &default_rev_before);

    let patch2_path = ord.work().parent().unwrap().join("worker2.patch");
    fs::write(
        &patch2_path,
        "--- a/shared.txt\n+++ b/shared.txt\n@@ -1,2 +1,2 @@\n line1\n-line2-patched\n+line2-saved\n",
    )
    .unwrap();
    ok(ord_in(
        &ord,
        &ws_worker,
        &[
            "apply",
            "--save",
            "-m",
            "applied",
            patch2_path.to_str().unwrap(),
        ],
    ));
    assert_eq!(
        fs::read_to_string(ws_worker.join("shared.txt")).unwrap(),
        "line1\nline2-saved\n"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("shared.txt")).unwrap(),
        "line1\nline2\n"
    );
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"observer", b"worker"]);
    assert_eq!(v.default_working_copy(), &default_rev_before);
}

#[test]
fn secondary_workspace_merge_and_resolve_isolate_default() {
    let ord = OrdHarness::new("ws-merge-resolve");
    ok(ord_command(&ord, &["init", "--no-git"]));

    fs::write(ord.work().join("shared.txt"), b"base\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "base"]));
    ok(ord_command(&ord, &["branch", "create", "side"]));

    // Commit on side branch in default, then switch back to main.
    ok(ord_command(&ord, &["switch", "side"]));
    fs::write(ord.work().join("shared.txt"), b"side version\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "side commit"]));
    ok(ord_command(&ord, &["switch", "main"]));

    let ws_worker = ord.work().parent().unwrap().join("ws-worker");
    let ws_observer = ord.work().parent().unwrap().join("ws-observer");
    ok(ord_command(
        &ord,
        &[
            "workspace",
            "add",
            ws_worker.to_str().unwrap(),
            "--name",
            "worker",
        ],
    ));
    ok(ord_command(
        &ord,
        &[
            "workspace",
            "add",
            ws_observer.to_str().unwrap(),
            "--name",
            "observer",
        ],
    ));

    // Snapshot default's untouched state.
    let default_rev_before = current_view(&ord).default_working_copy().clone();

    // Make a conflicting commit in worker.
    fs::write(ws_worker.join("shared.txt"), b"worker version\n").unwrap();
    ok(ord_in(&ord, &ws_worker, &["save", "-m", "worker commit"]));

    // 1. merge side in worker -> conflict only in worker.
    ok(ord_in(
        &ord,
        &ws_worker,
        &["merge", "side", "-m", "merge side"],
    ));
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"observer", b"worker"]);
    assert_eq!(v.default_working_copy(), &default_rev_before);
    assert_eq!(
        fs::read_to_string(ord.work().join("shared.txt")).unwrap(),
        "base\n"
    );

    // 2. resolve --take ours in worker -> resolves only worker.
    ok(ord_in(
        &ord,
        &ws_worker,
        &["resolve", "--take", "ours", "shared.txt"],
    ));
    assert_eq!(
        fs::read_to_string(ws_worker.join("shared.txt")).unwrap(),
        "worker version\n"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("shared.txt")).unwrap(),
        "base\n"
    );
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"observer", b"worker"]);
    assert_eq!(v.default_working_copy(), &default_rev_before);
}

fn git_in(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} in {} failed:\nstdout: {}\nstderr: {}",
        args,
        dir.display(),
        stdout(&out),
        stderr(&out)
    );
}

#[test]
fn secondary_workspace_pull_isolates_default_and_checks_worker_dirty_state() {
    let ord = colocated_repo("ws-pull-isolated");
    let root = ord.work().parent().unwrap().to_path_buf();
    let remote = root.join("remote.git");
    git_in(
        &root,
        &["init", "--bare", "-b", "main", remote.to_str().unwrap()],
    );

    fs::write(ord.work().join("README.md"), b"v1\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "v1"]));
    git_ok(&ord, &["remote", "add", "origin", remote.to_str().unwrap()]);
    git_ok(&ord, &["push", "-u", "origin", "main"]);

    let ws_worker = root.join("ws-worker");
    let ws_observer = root.join("ws-observer");
    ok(ord_command(
        &ord,
        &[
            "workspace",
            "add",
            ws_worker.to_str().unwrap(),
            "--name",
            "worker",
        ],
    ));
    ok(ord_command(
        &ord,
        &[
            "workspace",
            "add",
            ws_observer.to_str().unwrap(),
            "--name",
            "observer",
        ],
    ));

    // Attach worker to its own branch `feature` tracking `origin/feature`.
    ok(ord_in(&ord, &ws_worker, &["switch", "-c", "feature"]));
    git_in(&ws_worker, &["push", "-u", "origin", "feature"]);

    // Push a new upstream commit on `feature` from a separate clone.
    let other = root.join("other-clone");
    git_in(
        &root,
        &[
            "clone",
            "-b",
            "feature",
            remote.to_str().unwrap(),
            other.to_str().unwrap(),
        ],
    );
    git_in(&other, &["config", "user.name", "Upstream"]);
    git_in(&other, &["config", "user.email", "up@example.test"]);
    fs::write(other.join("README.md"), b"v2-upstream\n").unwrap();
    git_in(&other, &["add", "README.md"]);
    git_in(&other, &["commit", "-m", "upstream v2"]);
    git_in(&other, &["push", "origin", "feature"]);

    // Make default dirty! If `ord pull` in worker wrongly checked `view.working_copy`,
    // it would refuse to pull due to default's unsaved changes.
    fs::write(ord.work().join("default_dirty.txt"), b"uncommitted\n").unwrap();
    ok(ord_command(&ord, &["status"]));
    let default_rev_before = current_view(&ord).default_working_copy().clone();

    ok(ord_in(&ord, &ws_worker, &["pull"]));
    assert_eq!(
        fs::read_to_string(ws_worker.join("README.md")).unwrap(),
        "v2-upstream\n"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("README.md")).unwrap(),
        "v1\n"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("default_dirty.txt")).unwrap(),
        "uncommitted\n"
    );
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"observer", b"worker"]);
    assert_eq!(v.default_working_copy(), &default_rev_before);
}

#[test]
fn cross_workspace_abandon_and_squash_remap_secondary_workspace() {
    let ord = OrdHarness::new("ws-cross-remap");
    ok(ord_command(&ord, &["init", "--no-git"]));

    fs::write(ord.work().join("base.txt"), b"base\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "base"]));

    let ws_worker = ord.work().parent().unwrap().join("ws-worker");
    ok(ord_command(
        &ord,
        &[
            "workspace",
            "add",
            ws_worker.to_str().unwrap(),
            "--name",
            "worker",
        ],
    ));

    // Worker edits and snapshots a revision W1.
    fs::write(ws_worker.join("w1.txt"), b"from worker\n").unwrap();
    ok(ord_in(&ord, &ws_worker, &["status"]));
    let worker_rev_w1 = current_view(&ord).workspace(b"worker").unwrap().clone();

    // From default, abandon worker's current revision W1.
    ok(ord_command(&ord, &["abandon", &worker_rev_w1.render()]));
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"worker"]);
    let worker_after_abandon = v.workspace(b"worker").unwrap().clone();
    assert_ne!(
        worker_after_abandon, worker_rev_w1,
        "abandoning another workspace's revision must remap that workspace"
    );

    // Sync worker's stale wc-rev, create a commit + dirty working copy, then squash from default.
    ok(ord_in(&ord, &ws_worker, &["workspace", "update-stale"]));
    fs::write(ws_worker.join("p.txt"), b"parent\n").unwrap();
    ok(ord_in(&ord, &ws_worker, &["save", "-m", "worker parent"]));
    let parent_rev = {
        let v = current_view(&ord);
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let wc = pqvcs_kernel::history::Change::decode(
            &repo.store().get(v.workspace(b"worker").unwrap()).unwrap(),
        )
        .unwrap();
        wc.parents[0].clone()
    };
    fs::write(ws_worker.join("s.txt"), b"source\n").unwrap();
    ok(ord_in(&ord, &ws_worker, &["status"]));
    let worker_source_rev = current_view(&ord).workspace(b"worker").unwrap().clone();

    // From default, squash worker's working-copy revision into its parent.
    ok(ord_command(
        &ord,
        &[
            "squash",
            "--from",
            &worker_source_rev.render(),
            "--into",
            &parent_rev.render(),
            "-m",
            "squashed from default",
        ],
    ));
    let v = current_view(&ord);
    assert_secondary_workspaces_present(&v, &[b"worker"]);
    let worker_after_squash = v.workspace(b"worker").unwrap().clone();
    assert_ne!(
        worker_after_squash, worker_source_rev,
        "squashing another workspace's dropped source revision must remap that workspace"
    );
}

#[test]
fn mutation_commands_do_not_access_view_working_copy_field_directly() {
    fn visit(dir: &Path, hits: &mut Vec<String>) {
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                visit(&path, hits);
            } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                let text = fs::read_to_string(&path).unwrap();
                for (i, line) in text.lines().enumerate() {
                    if line.contains(".working_copy") {
                        hits.push(format!("{}:{}: {}", path.display(), i + 1, line.trim()));
                    }
                }
            }
        }
    }
    let mutate_src = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .join("pqvcs-cli-mutate/src");
    let mut hits = Vec::new();
    visit(&mutate_src, &mut hits);
    assert!(
        hits.is_empty(),
        "direct `.working_copy` access in pqvcs-cli-mutate/src (use repo.workspace_working_copy(&view) or view.default_working_copy()):\n{}",
        hits.join("\n")
    );
}
