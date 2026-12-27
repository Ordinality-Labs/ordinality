//! End-to-end multi-workspace safety and isolation tests for CLI commands.
//!
//! Verifies that:
//! 1. Mutating commands (`describe`, `squash`, `split`, `abandon`, `shelve`,
//!    `undo`) preserve secondary workspaces instead of erasing them.
//! 2. `ord squash` and `ord abandon` safely remap a secondary workspace when
//!    its revision is squashed away or abandoned.
//! 3. Workspace-local commands (`stash`, `shelve`, `apply`, `merge`, `resolve`,
//!    `who`, `bisect`, `git pull`) operate on the active secondary workspace
//!    without reading or mutating `default`.

use std::fs;
use std::path::Path;
use std::process::Command;

use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::View;
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::git::{colocated_repo, git_ok, ok, ord_command};
use pqvcs_cli_test_support::{stdout, OrdHarness};

fn ord_in(ord: &OrdHarness, dir: impl AsRef<Path>, args: &[&str]) -> Command {
    let mut cmd = ord_command(ord, args);
    cmd.current_dir(dir.as_ref());
    cmd
}

fn git_in(dir: impl AsRef<Path>, args: &[&str]) {
    let out = Command::new("git")
        .current_dir(dir.as_ref())
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn assert_workspace_present(ord: &OrdHarness, dir: impl AsRef<Path>, name: &str) {
    let out = ok(ord_in(ord, dir, &["workspace", "list"]));
    let text = stdout(&out);
    assert!(
        text.contains(name),
        "expected workspace '{name}' in workspace list, got:\n{text}"
    );
}

fn current_view(dir: impl AsRef<Path>) -> View {
    let repo = Repo::open(dir.as_ref(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let view_id = idx.current_view().unwrap();
    View::decode(&repo.store().get(view_id).unwrap()).unwrap()
}

#[test]
fn mutating_commands_preserve_secondary_workspaces() {
    let ord = OrdHarness::new("ws-preserve-mutating");
    ok(ord_command(&ord, &["init", "--no-git"]));

    fs::write(ord.work().join("base.txt"), b"base\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "base"]));

    let ws2 = ord.work().parent().unwrap().join("ws2");
    ok(ord_command(
        &ord,
        &[
            "workspace",
            "add",
            ws2.to_str().unwrap(),
            "--name",
            "worker",
        ],
    ));

    // 1. `ord describe` preserves secondary workspace.
    fs::write(ord.work().join("a.txt"), b"a1\n").unwrap();
    ok(ord_command(&ord, &["describe", "-m", "wip describe"]));
    assert_workspace_present(&ord, ord.work(), "worker");
    ok(ord_in(&ord, &ws2, &["status"]));

    // Save two revisions so we can squash, split, and abandon.
    ok(ord_command(&ord, &["save", "-m", "first"]));
    fs::write(ord.work().join("b.txt"), b"b1\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "second"]));

    // 2. `ord squash` preserves secondary workspace.
    ok(ord_command(&ord, &["squash", "-r", "@-"]));
    assert_workspace_present(&ord, ord.work(), "worker");
    ok(ord_in(&ord, &ws2, &["status"]));

    // 3. `ord split` preserves secondary workspace.
    ok(ord_command(
        &ord,
        &["split", "-r", "@-", "-m", "split a", "a.txt"],
    ));
    assert_workspace_present(&ord, ord.work(), "worker");
    ok(ord_in(&ord, &ws2, &["status"]));

    // 4. `ord abandon` preserves secondary workspace.
    ok(ord_command(&ord, &["abandon", "@-"]));
    assert_workspace_present(&ord, ord.work(), "worker");
    ok(ord_in(&ord, &ws2, &["status"]));

    // 5. `ord shelve push` and `ord shelve pop` preserve secondary workspace.
    fs::write(ord.work().join("shelved.txt"), b"temp\n").unwrap();
    ok(ord_command(
        &ord,
        &["shelve", "push", "s1", "-m", "my shelf"],
    ));
    assert_workspace_present(&ord, ord.work(), "worker");
    ok(ord_in(&ord, &ws2, &["status"]));

    ok(ord_command(&ord, &["shelve", "pop", "s1"]));
    assert_workspace_present(&ord, ord.work(), "worker");
    ok(ord_in(&ord, &ws2, &["status"]));

    // 6. `ord undo` and `ord undo --revision @- --yes` preserve secondary workspace.
    ok(ord_command(&ord, &["undo"]));
    assert_workspace_present(&ord, ord.work(), "worker");
    ok(ord_in(&ord, &ws2, &["status"]));

    ok(ord_command(&ord, &["undo", "--revision", "@-", "--yes"]));
    assert_workspace_present(&ord, ord.work(), "worker");
    ok(ord_in(&ord, &ws2, &["status"]));

    // Verify full repo integrity.
    ok(ord_command(&ord, &["verify"]));
}

#[test]
fn abandon_and_squash_remap_secondary_workspace_pointing_to_rewritten_revision() {
    let ord = OrdHarness::new("ws-remap-rewrite");
    ok(ord_command(&ord, &["init", "--no-git"]));

    fs::write(ord.work().join("base.txt"), b"v1\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "base"]));

    let ws2 = ord.work().parent().unwrap().join("ws2");
    ok(ord_command(
        &ord,
        &[
            "workspace",
            "add",
            ws2.to_str().unwrap(),
            "--name",
            "worker",
        ],
    ));

    // Make an edit in worker so worker's working copy has a distinct revision ID.
    fs::write(ws2.join("worker.txt"), b"worker edit\n").unwrap();
    ok(ord_in(&ord, &ws2, &["status"]));
    let worker_wc_before_abandon = current_view(ord.work())
        .workspace(b"worker")
        .expect("worker workspace must exist")
        .clone();

    // Abandon worker's working-copy revision from default.
    let worker_rev_hex = hex::encode(worker_wc_before_abandon.digest());
    ok(ord_command(&ord, &["abandon", &worker_rev_hex]));

    // Worker must still be registered and remapped to a fresh revision.
    let view_after_abandon = current_view(ord.work());
    let worker_wc_after_abandon = view_after_abandon
        .workspace(b"worker")
        .expect("worker workspace must survive abandon");
    assert_ne!(worker_wc_after_abandon, &worker_wc_before_abandon);
    ok(ord_in(&ord, &ws2, &["workspace", "update-stale"]));
    ok(ord_in(&ord, &ws2, &["status"]));

    // Now test `ord squash`: create an edit in worker, then squash worker's
    // working-copy revision into its parent from default.
    fs::write(ws2.join("worker_sq.txt"), b"squashed from worker\n").unwrap();
    ok(ord_in(&ord, &ws2, &["status"]));
    let worker_wc_before_squash = current_view(ord.work())
        .workspace(b"worker")
        .expect("worker workspace must exist")
        .clone();
    let worker_sq_hex = hex::encode(worker_wc_before_squash.digest());
    ok(ord_command(&ord, &["squash", "-r", &worker_sq_hex]));

    let view_after_squash = current_view(ord.work());
    let worker_wc_after_squash = view_after_squash
        .workspace(b"worker")
        .expect("worker workspace must survive squash");
    assert_ne!(worker_wc_after_squash, &worker_wc_before_squash);
    ok(ord_in(&ord, &ws2, &["workspace", "update-stale"]));
    ok(ord_in(&ord, &ws2, &["status"]));
    ok(ord_command(&ord, &["verify"]));
}

#[test]
fn secondary_workspace_commands_isolate_from_default() {
    let ord = OrdHarness::new("ws-command-isolation");
    ok(ord_command(&ord, &["init", "--no-git"]));

    fs::write(ord.work().join("shared.txt"), b"line1\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "initial"]));

    let ws2 = ord.work().parent().unwrap().join("ws2");
    ok(ord_command(
        &ord,
        &[
            "workspace",
            "add",
            ws2.to_str().unwrap(),
            "--name",
            "worker",
        ],
    ));

    // Put a distinct uncommitted change in default.
    fs::write(ord.work().join("default_only.txt"), b"stay in default\n").unwrap();
    ok(ord_command(&ord, &["status"]));
    let default_wc_before = current_view(ord.work()).default_working_copy().clone();

    // 1. `ord stash push` and `ord stash pop` in worker leave default untouched.
    fs::write(ws2.join("worker_stash.txt"), b"stashed in worker\n").unwrap();
    ok(ord_in(&ord, &ws2, &["stash", "push", "-m", "worker stash"]));
    assert!(!ws2.join("worker_stash.txt").exists());
    assert!(ord.work().join("default_only.txt").exists());
    assert_eq!(
        current_view(ord.work()).default_working_copy(),
        &default_wc_before
    );

    ok(ord_in(&ord, &ws2, &["stash", "pop"]));
    assert_eq!(
        fs::read_to_string(ws2.join("worker_stash.txt")).unwrap(),
        "stashed in worker\n"
    );
    assert!(!ord.work().join("worker_stash.txt").exists());
    assert_eq!(
        current_view(ord.work()).default_working_copy(),
        &default_wc_before
    );

    // 2. `ord shelve push` and `ord shelve pop` in worker leave default untouched.
    ok(ord_in(
        &ord,
        &ws2,
        &["shelve", "push", "wshelf", "-m", "worker shelf"],
    ));
    assert!(!ws2.join("worker_stash.txt").exists());
    assert_eq!(
        current_view(ord.work()).default_working_copy(),
        &default_wc_before
    );
    ok(ord_in(&ord, &ws2, &["shelve", "pop", "wshelf"]));
    assert!(ws2.join("worker_stash.txt").exists());
    assert_eq!(
        current_view(ord.work()).default_working_copy(),
        &default_wc_before
    );

    // 3. `ord who` in worker reads worker's working copy (including worker-only file).
    ok(ord_in(&ord, &ws2, &["save", "-m", "worker file save"]));
    let who_out = ok(ord_in(&ord, &ws2, &["who", "worker_stash.txt"]));
    assert!(
        stdout(&who_out).contains("stashed in worker") || stdout(&who_out).contains("worker"),
        "unexpected who output: {}",
        stdout(&who_out)
    );

    // 4. `ord apply` in worker patches worker without touching default.
    let patch_path = ord.work().parent().unwrap().join("worker.patch");
    fs::write(
        &patch_path,
        "--- a/shared.txt\n+++ b/shared.txt\n@@ -1 +1,2 @@\n line1\n+line2 from patch\n",
    )
    .unwrap();
    ok(ord_in(&ord, &ws2, &["apply", patch_path.to_str().unwrap()]));
    assert_eq!(
        fs::read_to_string(ws2.join("shared.txt")).unwrap(),
        "line1\nline2 from patch\n"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("shared.txt")).unwrap(),
        "line1\n"
    );
    assert_eq!(
        current_view(ord.work()).default_working_copy(),
        &default_wc_before
    );

    // 5. `ord merge` and `ord resolve` in worker leave default untouched.
    ok(ord_in(&ord, &ws2, &["save", "-m", "worker side"]));
    // Create a conflicting branch on the base commit via worker.
    ok(ord_in(
        &ord,
        &ws2,
        &["branch", "create", "side", "-r", "@--"],
    ));
    ok(ord_in(&ord, &ws2, &["switch", "side"]));
    fs::write(ws2.join("shared.txt"), b"line1\nline2 from side\n").unwrap();
    ok(ord_in(&ord, &ws2, &["save", "-m", "side edit"]));
    // Merge worker's previous branch (`main` was updated by worker's saves) into `side`.
    ok(ord_in(&ord, &ws2, &["merge", "main"]));
    // Resolve using --take theirs in worker.
    ok(ord_in(
        &ord,
        &ws2,
        &["resolve", "--take", "theirs", "shared.txt"],
    ));
    assert_eq!(
        fs::read_to_string(ws2.join("shared.txt")).unwrap(),
        "line1\nline2 from patch\n"
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("shared.txt")).unwrap(),
        "line1\n"
    );
    assert_eq!(
        current_view(ord.work()).default_working_copy(),
        &default_wc_before
    );
}

#[test]
fn bisect_state_is_workspace_local_and_does_not_block_default() {
    let ord = OrdHarness::new("ws-bisect-local");
    ok(ord_command(&ord, &["init", "--no-git"]));

    fs::write(ord.work().join("val.txt"), b"1\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "r1"]));
    let r1_hex = hex::encode(
        current_view(ord.work())
            .branches()
            .iter()
            .find(|(n, _)| n == b"main")
            .unwrap()
            .1
            .digest(),
    );

    fs::write(ord.work().join("val.txt"), b"2\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "r2"]));

    fs::write(ord.work().join("val.txt"), b"3\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "r3"]));

    let ws2 = ord.work().parent().unwrap().join("ws2");
    ok(ord_command(
        &ord,
        &[
            "workspace",
            "add",
            ws2.to_str().unwrap(),
            "--name",
            "worker",
        ],
    ));

    // Start bisect in worker.
    ok(ord_in(
        &ord,
        &ws2,
        &["bisect", "start", "--bad", "@", "--good", &r1_hex],
    ));

    // Shared `.ord/bisect-state.json` must NOT exist; worker's workspace dir MUST have it.
    assert!(!ord.work().join(".ord").join("bisect-state.json").exists());
    let bisect_state_path = {
        let worker_repo = Repo::open(&ws2, LockMode::Read).unwrap();
        worker_repo.workspace_dir().join("bisect-state.json")
    };
    assert!(bisect_state_path.exists());

    // Default workspace is unaffected and can still save freely.
    fs::write(ord.work().join("default_work.txt"), b"ok\n").unwrap();
    ok(ord_command(
        &ord,
        &["save", "-m", "default save during worker bisect"],
    ));

    // Reset bisect in worker and verify cleanup.
    ok(ord_in(&ord, &ws2, &["bisect", "reset"]));
    assert!(!bisect_state_path.exists());
}

#[test]
fn git_pull_in_secondary_workspace_preserves_workspaces_and_updates_active() {
    let ord = colocated_repo("ws-git-pull");
    fs::write(ord.work().join("init.txt"), b"initial\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "initial"]));

    // Create a bare remote and push initial main.
    let bare = ord.work().parent().unwrap().join("remote.git");
    git_in(
        ord.work().parent().unwrap(),
        &["init", "--bare", bare.to_str().unwrap()],
    );
    git_ok(&ord, &["remote", "add", "origin", bare.to_str().unwrap()]);
    git_ok(&ord, &["push", "-u", "origin", "main"]);

    // Add a secondary workspace (linked Git worktree) on a tracking branch `topic`.
    let ws2 = ord.work().parent().unwrap().join("ws2");
    ok(ord_command(
        &ord,
        &[
            "workspace",
            "add",
            ws2.to_str().unwrap(),
            "--name",
            "worker",
        ],
    ));
    git_in(&ws2, &["checkout", "-b", "topic"]);
    git_in(&ws2, &["push", "-u", "origin", "topic"]);

    // Push a new commit to `topic` on the bare remote from a separate clone.
    let peer = ord.work().parent().unwrap().join("peer");
    git_in(
        ord.work().parent().unwrap(),
        &[
            "clone",
            "-b",
            "topic",
            bare.to_str().unwrap(),
            peer.to_str().unwrap(),
        ],
    );
    git_in(&peer, &["config", "user.name", "Peer"]);
    git_in(&peer, &["config", "user.email", "peer@example.com"]);
    fs::write(peer.join("from_remote.txt"), b"hello remote\n").unwrap();
    git_in(&peer, &["add", "from_remote.txt"]);
    git_in(&peer, &["commit", "-m", "remote commit"]);
    git_in(&peer, &["push", "origin", "HEAD:topic"]);

    // Run `ord git pull` inside the secondary workspace.
    let default_wc_before = current_view(ord.work()).default_working_copy().clone();
    ok(ord_in(&ord, &ws2, &["git", "pull"]));

    // Secondary workspace remains registered, receives the pulled file, and
    // default's working copy is untouched.
    assert_workspace_present(&ord, &ws2, "worker");
    assert_eq!(
        fs::read_to_string(ws2.join("from_remote.txt")).unwrap(),
        "hello remote\n"
    );
    assert!(!ord.work().join("from_remote.txt").exists());
    assert_eq!(
        current_view(ord.work()).default_working_copy(),
        &default_wc_before
    );
}
