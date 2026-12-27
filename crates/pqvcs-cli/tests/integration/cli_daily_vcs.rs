//! Integration tests for daily native VCS commands:
//! - `ord branch` (`bookmark` alias): `list`, `list --json`, `create`, `set`, `delete`
//! - `ord switch` (`checkout` alias): `--create/-c`, `--detach`, `--dry-run`, `--force`
//! - `ord save --amend` and positional path-scoped `ord save [PATHS...]`
//! - `ord stash`: `push`, `list`, `list --json`, `pop`, `pop --dry-run`, `drop`
//! - `ord git clone` and `ord git pull` (`--dry-run`, `--ff-only`, `--rebase`, `--force`)
//! - `ord undo` + `ord verify` and guardrails (`refuse_git_in_progress`, agent scope & `--no-verify`)

use std::ffi::OsStr;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use pqvcs_cli_test_support::git::{
    bare_remote_with_seed, colocated_with_save_repo, disable_git_maintenance_at, git_executable,
    git_ok, git_text, ok_ord_in_process, ord_command, run_ord_in_process,
    run_ord_in_process_with_env,
};
use pqvcs_cli_test_support::{binary, shared_keys, stderr, stdout, OrdHarness};

fn run_ord(ord: &OrdHarness, args: &[&str]) -> Output {
    run_ord_in_process(ord, args)
}

fn scrub_git_env(cmd: &mut Command) {
    for var in [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
        "GIT_CONFIG_SYSTEM",
    ] {
        cmd.env_remove(var);
    }
    cmd.env("GIT_CONFIG_NOSYSTEM", "1");
    cmd.env(
        "GIT_CONFIG_GLOBAL",
        if cfg!(windows) { "NUL" } else { "/dev/null" },
    );
}

fn run_ord_in(work: &Path, key_dir: &Path, args: &[&str]) -> Output {
    run_ord_in_process_with_env(
        shared_keys(),
        work,
        args,
        &[
            ("PQVCS_KEY_DIR", Some(key_dir.as_os_str())),
            ("ORD_NO_PAGER", Some(OsStr::new("1"))),
            ("NO_COLOR", Some(OsStr::new("1"))),
        ],
    )
}

fn git_in(dir: &Path, args: &[&str]) -> String {
    let mut cmd = Command::new(git_executable());
    cmd.current_dir(dir).args(args);
    scrub_git_env(&mut cmd);
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn setup_bare_remote(name: &str) -> (OrdHarness, std::path::PathBuf, std::path::PathBuf) {
    bare_remote_with_seed(name)
}

#[test]
fn standalone_branch_and_switch_lifecycle_aliases_json_dry_run_undo_and_verify() {
    let ord = OrdHarness::shared("daily-branch-switch-standalone");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("a.txt"), b"v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "initial"]);

    // Bare `ord branch` defaults to `list`.
    let bare_list = ok_ord_in_process(&ord, &["branch"]);
    assert!(
        stdout(&bare_list).contains("* main"),
        "{}",
        stdout(&bare_list)
    );

    // `ord bookmark` alias + `--json`.
    let json_list = ok_ord_in_process(&ord, &["bookmark", "list", "--json"]);
    let json_text = stdout(&json_list);
    assert!(
        json_text.contains("\"schema\":\"ordinality.cli.v1\""),
        "{json_text}"
    );
    assert!(
        json_text.contains("\"command\":\"branch list\""),
        "{json_text}"
    );
    assert!(json_text.contains("\"name\":\"main\""), "{json_text}");
    assert!(json_text.contains("\"active\":true"), "{json_text}");

    // Invalid branch name and `@` target are rejected.
    let bad_name = run_ord(&ord, &["branch", "create", "bad..name"]);
    assert_eq!(bad_name.status.code(), Some(1));
    let at_target = run_ord(&ord, &["branch", "create", "feat", "-r", "@"]);
    assert_eq!(at_target.status.code(), Some(1));

    // Create branch `feature`.
    ok_ord_in_process(&ord, &["branch", "create", "feature"]);
    // Duplicate create fails.
    let dup = run_ord(&ord, &["branch", "create", "feature"]);
    assert_eq!(dup.status.code(), Some(1));

    // Dry-run switch does not mutate active branch.
    let dry = ok_ord_in_process(&ord, &["switch", "--dry-run", "feature"]);
    assert!(
        stdout(&dry).contains("would switch to branch feature"),
        "{}",
        stdout(&dry)
    );
    let still_main = ok_ord_in_process(&ord, &["branch", "list"]);
    assert!(
        stdout(&still_main).contains("* main"),
        "{}",
        stdout(&still_main)
    );

    // Switch to `feature` and save a commit — `feature` advances, `main` stays.
    ok_ord_in_process(&ord, &["switch", "feature"]);
    fs::write(ord.work().join("feat.txt"), b"from feature\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "feature commit"]);

    // `ord checkout` alias switches back to `main`.
    ok_ord_in_process(&ord, &["checkout", "main"]);
    assert!(!ord.work().join("feat.txt").exists());
    assert_eq!(fs::read(ord.work().join("a.txt")).unwrap(), b"v1\n");

    // `ord switch -c hotfix` creates and switches in one step.
    ok_ord_in_process(&ord, &["switch", "-c", "hotfix"]);
    fs::write(ord.work().join("hot.txt"), b"hotfix\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "hotfix commit"]);

    // Switch back to `main`, then delete `hotfix` and undo to restore it.
    ok_ord_in_process(&ord, &["switch", "main"]);
    ok_ord_in_process(&ord, &["branch", "delete", "hotfix"]);
    let after_del = ok_ord_in_process(&ord, &["branch", "list"]);
    assert!(
        !stdout(&after_del).contains("hotfix"),
        "{}",
        stdout(&after_del)
    );

    // Undo restores `hotfix` branch.
    ok_ord_in_process(&ord, &["undo"]);
    let after_undo_del = ok_ord_in_process(&ord, &["branch", "list"]);
    assert!(
        stdout(&after_undo_del).contains("hotfix"),
        "{}",
        stdout(&after_undo_del)
    );

    // Detached switch + save leaves `main` untouched.
    ok_ord_in_process(&ord, &["switch", "--detach", "main"]);
    fs::write(ord.work().join("detached.txt"), b"detached\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "detached commit"]);
    ok_ord_in_process(&ord, &["switch", "main"]);
    assert!(!ord.work().join("detached.txt").exists());

    // `branch set --force` moves `feature` to `main`.
    ok_ord_in_process(&ord, &["branch", "set", "feature", "-r", "main", "--force"]);
    ok_ord_in_process(&ord, &["switch", "feature"]);
    assert!(!ord.work().join("feat.txt").exists());

    // Full repository verification passes.
    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn colocated_branch_and_switch_updates_git_head_without_parked_drift_and_undo_restores() {
    let ord = colocated_with_save_repo("daily-branch-switch-colocated");

    assert_eq!(git_text(&ord, &["symbolic-ref", "HEAD"]), "refs/heads/main");

    ok_ord_in_process(&ord, &["branch", "create", "feat"]);
    let main_oid = git_text(&ord, &["rev-parse", "refs/heads/main"]);
    let feat_oid = git_text(&ord, &["rev-parse", "refs/heads/feat"]);
    assert_eq!(main_oid, feat_oid);

    ok_ord_in_process(&ord, &["switch", "feat"]);
    assert_eq!(git_text(&ord, &["symbolic-ref", "HEAD"]), "refs/heads/feat");

    fs::write(ord.work().join("feat.txt"), b"feature work\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "feat work"]);

    assert_eq!(git_text(&ord, &["symbolic-ref", "HEAD"]), "refs/heads/feat");
    let feat_after = git_text(&ord, &["rev-parse", "refs/heads/feat"]);
    let main_after = git_text(&ord, &["rev-parse", "refs/heads/main"]);
    assert_ne!(feat_after, main_oid);
    assert_eq!(main_after, main_oid);

    // No spurious refs/ord/parked/* drift refs created.
    let parked = git_text(&ord, &["for-each-ref", "refs/ord/parked"]);
    assert!(parked.is_empty(), "unexpected parked refs: {parked}");

    // Switch back to main -> .git/HEAD updates to refs/heads/main.
    ok_ord_in_process(&ord, &["switch", "main"]);
    assert_eq!(git_text(&ord, &["symbolic-ref", "HEAD"]), "refs/heads/main");
    assert!(!ord.work().join("feat.txt").exists());

    // Undo restores .git/HEAD back to refs/heads/feat and restores feat.txt.
    ok_ord_in_process(&ord, &["undo"]);
    assert_eq!(git_text(&ord, &["symbolic-ref", "HEAD"]), "refs/heads/feat");
    assert_eq!(
        fs::read(ord.work().join("feat.txt")).unwrap(),
        b"feature work\n"
    );

    let parked_after = git_text(&ord, &["for-each-ref", "refs/ord/parked"]);
    assert!(
        parked_after.is_empty(),
        "unexpected parked refs after undo: {parked_after}"
    );

    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn standalone_save_amend_and_path_scoped_save_with_evolog_undo_and_verify() {
    let ord = OrdHarness::shared("daily-save-amend-paths");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    // `--amend` on a fresh repo with no prior saved change fails cleanly.
    fs::write(ord.work().join("a.txt"), b"v1\n").unwrap();
    let amend_fresh = run_ord(&ord, &["save", "--amend", "-m", "no prior"]);
    assert_eq!(amend_fresh.status.code(), Some(1));

    fs::write(ord.work().join("b.txt"), b"v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "base"]);

    // Modify both files, then save only `a.txt`.
    fs::write(ord.work().join("a.txt"), b"v2\n").unwrap();
    fs::write(ord.work().join("b.txt"), b"v2\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "only a", "a.txt"]);

    // `b.txt` must remain unsaved in the working copy, while `a.txt` is clean.
    let st = ok_ord_in_process(&ord, &["status"]);
    let st_text = stdout(&st);
    assert!(st_text.contains("b.txt"), "{st_text}");
    assert!(!st_text.contains("a.txt"), "{st_text}");
    assert_eq!(fs::read(ord.work().join("b.txt")).unwrap(), b"v2\n");

    // Save `b.txt`.
    ok_ord_in_process(&ord, &["save", "-m", "only b", "b.txt"]);

    // Now amend that commit with an updated `b.txt` and new message.
    fs::write(ord.work().join("b.txt"), b"v3\n").unwrap();
    ok_ord_in_process(&ord, &["save", "--amend", "-m", "only b amended"]);

    // `ord evolog -r @-` records the predecessor chain.
    let evo = ok_ord_in_process(&ord, &["evolog", "-r", "@-"]);
    let evo_text = stdout(&evo);
    assert!(evo_text.contains("only b amended"), "{evo_text}");
    assert!(evo_text.contains("only b"), "{evo_text}");

    // `ord log` shows the amended commit.
    let log = ok_ord_in_process(&ord, &["log"]);
    assert!(stdout(&log).contains("only b amended"), "{}", stdout(&log));

    // Undo reverses the amend.
    ok_ord_in_process(&ord, &["undo"]);
    let log_after_undo = ok_ord_in_process(&ord, &["log"]);
    assert!(
        !stdout(&log_after_undo).contains("only b amended"),
        "{}",
        stdout(&log_after_undo)
    );

    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn standalone_stash_push_list_json_pop_dry_run_drop_undo_and_verify() {
    let ord = OrdHarness::shared("daily-stash-lifecycle");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("a.txt"), b"base a\n").unwrap();
    fs::write(ord.work().join("b.txt"), b"base b\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "base"]);

    // Create dirty edits and stash them.
    fs::write(ord.work().join("a.txt"), b"wip a\n").unwrap();
    fs::write(ord.work().join("new.txt"), b"new file\n").unwrap();
    ok_ord_in_process(&ord, &["stash", "push", "-m", "wip work"]);

    // Working copy is clean after stash push.
    assert_eq!(fs::read(ord.work().join("a.txt")).unwrap(), b"base a\n");
    assert!(!ord.work().join("new.txt").exists());

    // Bare `ord stash` defaults to `list`, and `--json` emits cli.v1 envelope.
    let bare = ok_ord_in_process(&ord, &["stash"]);
    assert!(stdout(&bare).contains("wip work"), "{}", stdout(&bare));

    let json = ok_ord_in_process(&ord, &["stash", "list", "--json"]);
    let json_text = stdout(&json);
    assert!(
        json_text.contains("\"schema\":\"ordinality.cli.v1\""),
        "{json_text}"
    );
    assert!(
        json_text.contains("\"command\":\"stash list\""),
        "{json_text}"
    );
    assert!(
        json_text.contains("\"message\":\"wip work\""),
        "{json_text}"
    );

    // Advance history on `b.txt` before popping.
    fs::write(ord.work().join("b.txt"), b"updated b\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "update b"]);

    // Dry-run pop does not mutate files or drop the stash.
    let dry = ok_ord_in_process(&ord, &["stash", "pop", "--dry-run"]);
    assert!(
        stdout(&dry).contains("would pop stash@{0}"),
        "{}",
        stdout(&dry)
    );
    assert_eq!(fs::read(ord.work().join("a.txt")).unwrap(), b"base a\n");
    assert!(!ord.work().join("new.txt").exists());

    // Real pop merges stashed edits onto updated `b.txt`.
    ok_ord_in_process(&ord, &["stash", "pop"]);
    assert_eq!(fs::read(ord.work().join("a.txt")).unwrap(), b"wip a\n");
    assert_eq!(fs::read(ord.work().join("b.txt")).unwrap(), b"updated b\n");
    assert_eq!(fs::read(ord.work().join("new.txt")).unwrap(), b"new file\n");

    let empty_list = ok_ord_in_process(&ord, &["stash", "list"]);
    assert_eq!(
        stdout(&empty_list).trim(),
        "no stashes",
        "{}",
        stdout(&empty_list)
    );

    // Undo restores the stash entry and clean working copy.
    ok_ord_in_process(&ord, &["undo"]);
    assert_eq!(fs::read(ord.work().join("a.txt")).unwrap(), b"base a\n");
    assert!(!ord.work().join("new.txt").exists());
    let restored_list = ok_ord_in_process(&ord, &["stash", "list"]);
    assert!(
        stdout(&restored_list).contains("wip work"),
        "{}",
        stdout(&restored_list)
    );

    // Drop stash@{0}, then undo restores it again.
    ok_ord_in_process(&ord, &["stash", "drop", "0"]);
    let after_drop = ok_ord_in_process(&ord, &["stash", "list"]);
    assert_eq!(
        stdout(&after_drop).trim(),
        "no stashes",
        "{}",
        stdout(&after_drop)
    );

    ok_ord_in_process(&ord, &["undo"]);
    let after_undo_drop = ok_ord_in_process(&ord, &["stash", "list"]);
    assert!(
        stdout(&after_undo_drop).contains("wip work"),
        "{}",
        stdout(&after_undo_drop)
    );

    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn git_clone_creates_colocated_repo_and_supports_branch_switch_save_verify() {
    let (dir, bare, _seed) = setup_bare_remote("daily-git-clone");
    let key_dir_buf = shared_keys().key_dir();
    let key_dir = key_dir_buf.as_path();
    let dest = dir.dir().join("cloned");

    let clone_out = run_ord_in(
        dir.dir(),
        key_dir,
        &[
            "git",
            "clone",
            bare.to_str().unwrap(),
            dest.to_str().unwrap(),
        ],
    );
    assert!(
        clone_out.status.success(),
        "ord git clone failed:\nstdout: {}\nstderr: {}",
        stdout(&clone_out),
        stderr(&clone_out)
    );
    assert!(
        stdout(&clone_out).contains("next: cd cloned && ord status,"),
        "expected cd hint in clone summary:\n{}",
        stdout(&clone_out)
    );
    disable_git_maintenance_at(&dest);

    let status_in_clone = run_ord_in(&dest, key_dir, &["status"]);
    assert!(
        status_in_clone.status.success(),
        "{}",
        stderr(&status_in_clone)
    );

    assert!(dest.join(".git").exists());
    assert!(dest.join(".ord").exists());
    assert_eq!(
        fs::read(dest.join("readme.txt")).unwrap(),
        b"hello remote\n"
    );

    // Create a branch, switch, save, and verify inside the cloned repo.
    let out = run_ord_in(&dest, key_dir, &["branch", "create", "feat"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = run_ord_in(&dest, key_dir, &["switch", "feat"]);
    assert!(out.status.success(), "{}", stderr(&out));
    fs::write(dest.join("feat.txt"), b"from clone\n").unwrap();
    let out = run_ord_in(&dest, key_dir, &["save", "-m", "feat on clone"]);
    assert!(out.status.success(), "{}", stderr(&out));

    assert_eq!(git_in(&dest, &["symbolic-ref", "HEAD"]), "refs/heads/feat");

    let verify = run_ord_in(&dest, key_dir, &["verify"]);
    assert!(verify.status.success(), "{}", stderr(&verify));
}

#[test]
fn git_pull_fast_forward_rebase_ff_only_dry_run_and_verify() {
    let (dir, bare, seed) = setup_bare_remote("daily-git-pull");
    let key_dir_buf = shared_keys().key_dir();
    let key_dir = key_dir_buf.as_path();
    let local = dir.dir().join("local");

    let clone_out = run_ord_in(
        dir.dir(),
        key_dir,
        &[
            "git",
            "clone",
            bare.to_str().unwrap(),
            local.to_str().unwrap(),
        ],
    );
    assert!(clone_out.status.success(), "{}", stderr(&clone_out));
    disable_git_maintenance_at(&local);

    // Push a fast-forward commit from seed to bare remote.
    fs::write(seed.join("remote1.txt"), b"remote 1\n").unwrap();
    git_in(&seed, &["add", "remote1.txt"]);
    git_in(&seed, &["commit", "-m", "remote commit 1"]);
    git_in(&seed, &["push", "origin", "main"]);

    // Dry-run pull before fetch previews fetching without mutating working copy.
    let dry_before = run_ord_in(&local, key_dir, &["git", "pull", "--dry-run"]);
    assert!(dry_before.status.success(), "{}", stderr(&dry_before));
    assert!(
        stdout(&dry_before).contains("Would fetch from origin"),
        "{}",
        stdout(&dry_before)
    );
    assert!(!local.join("remote1.txt").exists());

    // After `ord git fetch`, `ord git pull --dry-run` previews fast-forward.
    let fetch1 = run_ord_in(&local, key_dir, &["git", "fetch"]);
    assert!(fetch1.status.success(), "{}", stderr(&fetch1));
    let dry = run_ord_in(&local, key_dir, &["git", "pull", "--dry-run"]);
    assert!(dry.status.success(), "{}", stderr(&dry));
    assert!(stdout(&dry).contains("fast-forward"), "{}", stdout(&dry));
    assert!(!local.join("remote1.txt").exists());

    // Fast-forward pull succeeds with `--ff-only` and reports commit count + diffstat.
    let ff = run_ord_in(&local, key_dir, &["git", "pull", "--ff-only"]);
    assert!(ff.status.success(), "{}", stderr(&ff));
    let ff_out = stdout(&ff);
    assert!(
        ff_out.contains("Fast-forwarded main to ") && ff_out.contains("origin/main, 1 commit)"),
        "{ff_out}"
    );
    assert!(ff_out.contains("remote1.txt"), "{ff_out}");
    assert!(
        ff_out.contains("1 file changed, 1 insertion(+), 0 deletions(-)"),
        "{ff_out}"
    );
    assert_eq!(fs::read(local.join("remote1.txt")).unwrap(), b"remote 1\n");

    let verify1 = run_ord_in(&local, key_dir, &["verify"]);
    assert!(verify1.status.success(), "{}", stderr(&verify1));

    // Local-ahead branch reports ahead commit count instead of `Already up to date.`.
    fs::write(local.join("local.txt"), b"local work\n").unwrap();
    let save_local = run_ord_in(&local, key_dir, &["save", "-m", "local commit"]);
    assert!(save_local.status.success(), "{}", stderr(&save_local));

    let dry_ahead = run_ord_in(
        &local,
        key_dir,
        &["--color=always", "git", "pull", "--dry-run"],
    );
    assert!(dry_ahead.status.success(), "{}", stderr(&dry_ahead));
    let dry_ahead_out = stdout(&dry_ahead);
    assert!(dry_ahead_out.contains('\x1b'), "{dry_ahead_out:?}");
    assert!(
        dry_ahead_out.contains("ahead") && dry_ahead_out.contains("1 commit"),
        "{dry_ahead_out}"
    );

    let pull_ahead = run_ord_in(&local, key_dir, &["git", "pull"]);
    assert!(pull_ahead.status.success(), "{}", stderr(&pull_ahead));
    let pull_ahead_out = stdout(&pull_ahead);
    assert!(
        pull_ahead_out.contains("main is ahead of origin/main (1 commit); nothing to pull."),
        "{pull_ahead_out}"
    );
    assert!(
        !pull_ahead_out.contains("Already up to date."),
        "{pull_ahead_out}"
    );

    // Now create divergence: push remote2.txt while local already has local.txt.
    fs::write(seed.join("remote2.txt"), b"remote 2\n").unwrap();
    git_in(&seed, &["add", "remote2.txt"]);
    git_in(&seed, &["commit", "-m", "remote commit 2"]);
    git_in(&seed, &["push", "origin", "main"]);

    // `--ff-only` refuses on diverged branch.
    let ff_fail = run_ord_in(&local, key_dir, &["git", "pull", "--ff-only"]);
    assert_eq!(ff_fail.status.code(), Some(1));
    assert!(
        stderr(&ff_fail).contains("diverged"),
        "{}",
        stderr(&ff_fail)
    );

    // Fetch upstream so dry-run can detect divergence without network I/O.
    let fetch2 = run_ord_in(&local, key_dir, &["git", "fetch"]);
    assert!(fetch2.status.success(), "{}", stderr(&fetch2));

    let head_before_pull = git_in(&local, &["rev-parse", "HEAD"]);

    // Bare `ord git pull --dry-run` and `--dry-run --json` refuse diverged branches by default.
    let dry_default = run_ord_in(&local, key_dir, &["git", "pull", "--dry-run"]);
    assert_eq!(dry_default.status.code(), Some(1));
    let dry_default_err = stderr(&dry_default);
    assert!(
        dry_default_err.contains("diverged")
            && dry_default_err.contains("ord pull --rebase")
            && dry_default_err.contains("ord pull --merge"),
        "{dry_default_err}"
    );
    assert!(!local.join("remote2.txt").exists());

    let dry_default_json = run_ord_in(&local, key_dir, &["git", "pull", "--dry-run", "--json"]);
    assert_eq!(dry_default_json.status.code(), Some(1));
    let dry_json_combined = format!(
        "{}\n{}",
        stdout(&dry_default_json),
        stderr(&dry_default_json)
    );
    assert!(
        dry_json_combined.contains("diverged")
            && dry_json_combined.contains("ord pull --rebase")
            && dry_json_combined.contains("ord pull --merge"),
        "{dry_json_combined}"
    );

    // Explicit `ord git pull --rebase --dry-run` previews rebase.
    let dry_rebase = run_ord_in(&local, key_dir, &["git", "pull", "--rebase", "--dry-run"]);
    assert!(dry_rebase.status.success(), "{}", stderr(&dry_rebase));
    assert!(
        stdout(&dry_rebase).contains("rebase"),
        "{}",
        stdout(&dry_rebase)
    );
    assert!(!local.join("remote2.txt").exists());

    // Bare `ord git pull` refuses diverged branches and preserves local commit ID.
    let pull_default = run_ord_in(&local, key_dir, &["git", "pull"]);
    assert_eq!(pull_default.status.code(), Some(1));
    let pull_default_err = stderr(&pull_default);
    assert!(
        pull_default_err.contains("diverged")
            && pull_default_err.contains("ord pull --rebase")
            && pull_default_err.contains("ord pull --merge"),
        "{pull_default_err}"
    );
    assert_eq!(git_in(&local, &["rev-parse", "HEAD"]), head_before_pull);
    assert!(!local.join("remote2.txt").exists());

    // Explicit `ord git pull --rebase` rebases local work onto origin/main.
    let pull_rebase = run_ord_in(&local, key_dir, &["git", "pull", "--rebase"]);
    assert!(pull_rebase.status.success(), "{}", stderr(&pull_rebase));
    assert_eq!(fs::read(local.join("remote2.txt")).unwrap(), b"remote 2\n");
    assert_eq!(fs::read(local.join("local.txt")).unwrap(), b"local work\n");

    let verify2 = run_ord_in(&local, key_dir, &["verify"]);
    assert!(verify2.status.success(), "{}", stderr(&verify2));
}

#[test]
fn guardrails_git_in_progress_and_agent_scope_enforced_on_new_commands() {
    let ord = colocated_with_save_repo("daily-guardrails");
    ok_ord_in_process(&ord, &["branch", "create", "other"]);

    // Simulate an in-progress Git merge.
    fs::write(
        ord.work().join(".git/MERGE_HEAD"),
        b"0123456789012345678901234567890123456789\n",
    )
    .unwrap();

    // `ord switch` refuses during Git merge unless `--force`.
    let sw_refused = run_ord(&ord, &["switch", "other"]);
    assert_eq!(sw_refused.status.code(), Some(1));
    assert!(
        stderr(&sw_refused).contains("Git merge is in progress"),
        "{}",
        stderr(&sw_refused)
    );
    let sw_forced = run_ord(&ord, &["switch", "--force", "other"]);
    assert!(sw_forced.status.success(), "{}", stderr(&sw_forced));

    // `ord stash push` refuses during Git merge unless `--force`.
    fs::write(ord.work().join("dirty.txt"), b"dirty\n").unwrap();
    let st_refused = run_ord(&ord, &["stash", "push"]);
    assert_eq!(st_refused.status.code(), Some(1));
    assert!(
        stderr(&st_refused).contains("Git merge is in progress"),
        "{}",
        stderr(&st_refused)
    );
    let st_forced = run_ord(&ord, &["stash", "push", "--force"]);
    assert!(st_forced.status.success(), "{}", stderr(&st_forced));

    // `ord stash pop` refuses during Git merge unless `--force`.
    let pop_refused = run_ord(&ord, &["stash", "pop"]);
    assert_eq!(pop_refused.status.code(), Some(1));
    assert!(
        stderr(&pop_refused).contains("Git merge is in progress"),
        "{}",
        stderr(&pop_refused)
    );

    // Clear merge marker and verify clean Git/Ord state.
    fs::remove_file(ord.work().join(".git/MERGE_HEAD")).unwrap();
    git_ok(&ord, &["status", "--short"]);
    ok_ord_in_process(&ord, &["verify"]);

    // Agent guardrails: `--no-verify` refused and `deny_paths` enforced on path-scoped save and `--amend`.
    let agent_ord = OrdHarness::shared("daily-agent-guardrails");
    ok_ord_in_process(&agent_ord, &["init", "--no-git"]);
    fs::create_dir_all(agent_ord.work().join("secrets")).unwrap();
    fs::write(agent_ord.work().join("allowed.txt"), b"ok\n").unwrap();
    ok_ord_in_process(&agent_ord, &["save", "-m", "initial"]);

    // Configure agent deny_paths = ["secrets/**"].
    ok_ord_in_process(
        &agent_ord,
        &["config", "set", "--local", "agent.deny_paths", "secrets/**"],
    );

    let ord_bin = binary();
    // 1. Agent cannot use `--no-verify` on `ord save --amend`.
    let no_verify_out = ord_command(
        &agent_ord,
        &[
            "agent",
            "--",
            ord_bin.to_str().unwrap(),
            "save",
            "--amend",
            "--no-verify",
            "-m",
            "bypass",
        ],
    )
    .output()
    .unwrap();
    assert_ne!(no_verify_out.status.code(), Some(0));
    assert!(
        stderr(&no_verify_out).contains("--no-verify"),
        "{}",
        stderr(&no_verify_out)
    );

    // 2. Agent cannot save denied path via path-scoped `ord save secrets/token.txt`.
    let script = format!(
        "printf 'secret\\n' > secrets/token.txt && '{}' save -m leak secrets/token.txt",
        ord_bin.display()
    );
    let scope_out = ord_command(&agent_ord, &["agent", "--", "sh", "-c", &script])
        .output()
        .unwrap();
    assert_ne!(scope_out.status.code(), Some(0));
    assert!(
        stderr(&scope_out).contains("secrets/token.txt")
            || stderr(&scope_out).contains("denied")
            || stderr(&scope_out).contains("scope"),
        "{}",
        stderr(&scope_out)
    );
}

#[test]
fn top_level_clone_supports_flags_json_and_recovers_on_failed_init() {
    let (dir, bare, seed) = setup_bare_remote("top-level-clone");
    let key_dir_buf = shared_keys().key_dir();
    let key_dir = key_dir_buf.as_path();

    // Push a second branch so `--branch` can select it explicitly.
    git_in(&seed, &["checkout", "-b", "release"]);
    fs::write(seed.join("release.txt"), b"release v1\n").unwrap();
    git_in(&seed, &["add", "release.txt"]);
    git_in(&seed, &["commit", "-m", "release branch commit"]);
    git_in(&seed, &["push", "origin", "release"]);

    // 1. Basic top-level `ord clone <url> <dir>` produces a clean colocated repo.
    let dest = dir.dir().join("cloned-top");
    let clone_out = run_ord_in(
        dir.dir(),
        key_dir,
        &["clone", bare.to_str().unwrap(), dest.to_str().unwrap()],
    );
    assert!(
        clone_out.status.success(),
        "ord clone failed:\nstdout: {}\nstderr: {}",
        stdout(&clone_out),
        stderr(&clone_out)
    );
    disable_git_maintenance_at(&dest);
    assert!(dest.join(".git").exists());
    assert!(dest.join(".ord").exists());
    let status = run_ord_in(&dest, key_dir, &["status"]);
    assert!(status.status.success(), "{}", stderr(&status));
    assert!(
        stdout(&status).contains("clean") || !stdout(&status).contains("modified"),
        "{}",
        stdout(&status)
    );
    let verify = run_ord_in(&dest, key_dir, &["verify"]);
    assert!(verify.status.success(), "{}", stderr(&verify));

    // 2. `--branch`, `--depth`, `--recursive`, and `--json` envelope.
    let dest_json = dir.dir().join("cloned-release");
    let json_out = run_ord_in(
        dir.dir(),
        key_dir,
        &[
            "clone",
            "--branch",
            "release",
            "--depth",
            "1",
            "--recursive",
            "--json",
            bare.to_str().unwrap(),
            dest_json.to_str().unwrap(),
        ],
    );
    assert!(
        json_out.status.success(),
        "ord clone --json failed:\nstdout: {}\nstderr: {}",
        stdout(&json_out),
        stderr(&json_out)
    );
    disable_git_maintenance_at(&dest_json);
    let json_text = stdout(&json_out);
    assert!(
        json_text.contains("\"schema\":\"pqvcs/clone/v1\"")
            && json_text.contains("\"ok\":true")
            && json_text.contains("\"command\":\"clone\"")
            && json_text.contains("\"branch\":\"release\""),
        "unexpected clone --json output:\n{json_text}"
    );
    assert_eq!(
        fs::read(dest_json.join("release.txt")).unwrap(),
        b"release v1\n"
    );

    // 3. Leading-dash arguments are rejected before invoking git.
    let bad_url = run_ord_in(dir.dir(), key_dir, &["clone", "--upload-pack=evil"]);
    assert!(!bad_url.status.success());

    // 4. Key-store inside clone target fails cleanly without leaving a half-cloned directory.
    let dest_fail = dir.dir().join("cloned-bad-keys");
    let bad_key_dir = dest_fail.join("keys");
    let fail_out = run_ord_in(
        dir.dir(),
        &bad_key_dir,
        &["clone", bare.to_str().unwrap(), dest_fail.to_str().unwrap()],
    );
    assert!(!fail_out.status.success());
    assert!(
        !dest_fail.join(".git").exists(),
        "failed clone must not leave a half-cloned .git directory"
    );
}

#[test]
fn top_level_pull_ff_undo_diverge_merge_rebase_conflict_and_json() {
    let (dir, bare, seed) = setup_bare_remote("top-level-pull");
    let key_dir_buf = shared_keys().key_dir();
    let key_dir = key_dir_buf.as_path();
    let local = dir.dir().join("local");

    let clone_out = run_ord_in(
        dir.dir(),
        key_dir,
        &["clone", bare.to_str().unwrap(), local.to_str().unwrap()],
    );
    assert!(clone_out.status.success(), "{}", stderr(&clone_out));
    disable_git_maintenance_at(&local);

    // 1. Verify `ord pull --help` and `ord git pull --help` document `--ff-only` default.
    for help_args in [&["pull", "--help"][..], &["git", "pull", "--help"][..]] {
        let help = run_ord_in(&local, key_dir, help_args);
        assert!(help.status.success(), "{}", stderr(&help));
        let help_text = stdout(&help);
        let summary_line = help_text.lines().next().unwrap_or("");
        assert!(
            summary_line.contains("--ff-only")
                && summary_line.contains("default")
                && summary_line.contains("--rebase")
                && summary_line.contains("--merge"),
            "expected --ff-only default and --rebase/--merge in summary line of `ord {}`, got:\n{help_text}",
            help_args.join(" ")
        );
    }

    // 2. Push a remote commit and fast-forward with top-level `ord pull --json`.
    fs::write(seed.join("ff.txt"), b"fast-forward\n").unwrap();
    git_in(&seed, &["add", "ff.txt"]);
    git_in(&seed, &["commit", "-m", "remote ff"]);
    git_in(&seed, &["push", "origin", "main"]);

    let ff_json = run_ord_in(&local, key_dir, &["pull", "--json"]);
    assert!(
        ff_json.status.success(),
        "ord pull --json failed:\nstdout: {}\nstderr: {}",
        stdout(&ff_json),
        stderr(&ff_json)
    );
    let ff_json_text = stdout(&ff_json);
    assert!(
        ff_json_text.contains("\"schema\":\"pqvcs/pull/v1\"")
            && ff_json_text.contains("\"ok\":true")
            && ff_json_text.contains("\"command\":\"pull\"")
            && ff_json_text.contains("\"action\":\"fast_forward\""),
        "unexpected pull --json output:\n{ff_json_text}"
    );
    assert_eq!(fs::read(local.join("ff.txt")).unwrap(), b"fast-forward\n");

    // `ord undo` restores working copy and history back to before the pull.
    let undo_ff = run_ord_in(&local, key_dir, &["undo"]);
    assert!(undo_ff.status.success(), "{}", stderr(&undo_ff));
    assert!(!local.join("ff.txt").exists());
    // Re-apply fast-forward so we are back in sync with origin/main.
    let ff_again = run_ord_in(&local, key_dir, &["pull", "--ff-only"]);
    assert!(ff_again.status.success(), "{}", stderr(&ff_again));
    assert_eq!(fs::read(local.join("ff.txt")).unwrap(), b"fast-forward\n");

    // 2. Diverge cleanly (different files) and verify `--ff-only` guidance + `--merge`.
    fs::write(seed.join("remote-merge.txt"), b"from remote\n").unwrap();
    git_in(&seed, &["add", "remote-merge.txt"]);
    git_in(&seed, &["commit", "-m", "remote diverge"]);
    git_in(&seed, &["push", "origin", "main"]);

    fs::write(local.join("local-merge.txt"), b"from local\n").unwrap();
    let save_local = run_ord_in(&local, key_dir, &["save", "-m", "local diverge"]);
    assert!(save_local.status.success(), "{}", stderr(&save_local));

    let head_before_bare_pull = git_in(&local, &["rev-parse", "HEAD"]);
    let bare_pull_err = run_ord_in(&local, key_dir, &["pull"]);
    assert_eq!(bare_pull_err.status.code(), Some(1));
    let bare_err_text = stderr(&bare_pull_err);
    assert!(
        bare_err_text.contains("ord pull --rebase") && bare_err_text.contains("ord pull --merge"),
        "expected next-step guidance in bare `ord pull` error, got:\n{bare_err_text}"
    );
    assert_eq!(
        git_in(&local, &["rev-parse", "HEAD"]),
        head_before_bare_pull
    );

    let bare_dry_err = run_ord_in(&local, key_dir, &["pull", "--dry-run"]);
    assert_eq!(bare_dry_err.status.code(), Some(1));
    let bare_dry_json_err = run_ord_in(&local, key_dir, &["pull", "--dry-run", "--json"]);
    assert_eq!(bare_dry_json_err.status.code(), Some(1));

    let ff_only_err = run_ord_in(&local, key_dir, &["pull", "--ff-only"]);
    assert_eq!(ff_only_err.status.code(), Some(1));
    let err_text = stderr(&ff_only_err);
    assert!(
        err_text.contains("ord pull --rebase") && err_text.contains("ord pull --merge"),
        "expected next-step guidance in --ff-only error, got:\n{err_text}"
    );

    let merge_pull = run_ord_in(&local, key_dir, &["pull", "--merge"]);
    assert!(
        merge_pull.status.success(),
        "ord pull --merge failed:\nstdout: {}\nstderr: {}",
        stdout(&merge_pull),
        stderr(&merge_pull)
    );
    assert_eq!(
        fs::read(local.join("remote-merge.txt")).unwrap(),
        b"from remote\n"
    );
    assert_eq!(
        fs::read(local.join("local-merge.txt")).unwrap(),
        b"from local\n"
    );
    let verify_merge = run_ord_in(&local, key_dir, &["verify"]);
    assert!(verify_merge.status.success(), "{}", stderr(&verify_merge));

    // Undo the merge pull and verify clean restoration.
    let undo_merge = run_ord_in(&local, key_dir, &["undo"]);
    assert!(undo_merge.status.success(), "{}", stderr(&undo_merge));
    assert!(!local.join("remote-merge.txt").exists());
    assert_eq!(
        fs::read(local.join("local-merge.txt")).unwrap(),
        b"from local\n"
    );

    // 3. Diverge with overlapping edits on the same file and verify `ord pull --rebase`
    //    preserves conflict entries and `ord undo` restores cleanly.
    fs::write(seed.join("readme.txt"), b"remote edit\n").unwrap();
    git_in(&seed, &["add", "readme.txt"]);
    git_in(&seed, &["commit", "-m", "remote conflict edit"]);
    git_in(&seed, &["push", "origin", "main"]);

    fs::write(local.join("readme.txt"), b"local edit\n").unwrap();
    let save_conflict = run_ord_in(&local, key_dir, &["save", "-m", "local conflict edit"]);
    assert!(save_conflict.status.success(), "{}", stderr(&save_conflict));

    let rebase_conflict = run_ord_in(&local, key_dir, &["pull", "--rebase"]);
    assert!(
        rebase_conflict.status.success(),
        "ord pull --rebase should record conflict entries:\nstdout: {}\nstderr: {}",
        stdout(&rebase_conflict),
        stderr(&rebase_conflict)
    );
    let readme_after = fs::read_to_string(local.join("readme.txt")).unwrap();
    assert!(
        readme_after.contains("<<<<<<<") || readme_after.contains("conflict"),
        "expected conflict markers in readme.txt, got:\n{readme_after}"
    );
    let status_conflict = run_ord_in(&local, key_dir, &["status"]);
    assert!(status_conflict.status.success());
    assert!(
        stdout(&status_conflict).to_lowercase().contains("conflict"),
        "{}",
        stdout(&status_conflict)
    );

    let undo_rebase = run_ord_in(&local, key_dir, &["undo"]);
    assert!(undo_rebase.status.success(), "{}", stderr(&undo_rebase));
    assert_eq!(fs::read(local.join("readme.txt")).unwrap(), b"local edit\n");
    let verify_final = run_ord_in(&local, key_dir, &["verify"]);
    assert!(verify_final.status.success(), "{}", stderr(&verify_final));
}
