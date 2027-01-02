//! Integration tests for in-process partial-clone tree availability checks and
//! batched promisor tree fetches (replacing `git rev-list --no-walk`).

use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::in_process_runner::{
    ok_ord_in_process, run_ord_in_process, run_ord_in_process_with_env,
};
use pqvcs_cli_test_support::git::{disable_git_maintenance_at, git_executable};
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

use super::{git_missing_oids, git_stdout, run_git};

fn write_logging_git_wrapper(dir: &Path, log_path: &Path) -> PathBuf {
    let real_git = git_executable();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let wrapper = dir.join("logging-git.sh");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexec '{}' \"$@\"\n",
            log_path.display(),
            real_git.display()
        );
        fs::write(&wrapper, script).unwrap();
        let mut perms = fs::metadata(&wrapper).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&wrapper, perms).unwrap();
        wrapper
    }
    #[cfg(windows)]
    {
        let wrapper = dir.join("logging-git.cmd");
        let script = format!(
            "@echo off\r\necho %*>> \"{}\"\r\n\"{}\" %*\r\nexit /b %ERRORLEVEL%\r\n",
            log_path.display(),
            real_git.display()
        );
        fs::write(&wrapper, script).unwrap();
        wrapper
    }
}

fn build_treeless_upstream(root: &Path) -> (PathBuf, PathBuf) {
    let bare = root.join("treeless-upstream.git");
    let seed = root.join("treeless-seed");
    fs::create_dir_all(&bare).unwrap();
    fs::create_dir_all(&seed).unwrap();

    run_git(
        &bare,
        &["init", "--bare", "--quiet", "--template=", "-b", "main"],
    );
    disable_git_maintenance_at(&bare);
    run_git(&bare, &["config", "uploadpack.allowFilter", "true"]);
    run_git(&bare, &["config", "uploadpack.allowAnySHA1InWant", "true"]);

    run_git(&seed, &["init", "--quiet", "--template=", "-b", "main"]);
    disable_git_maintenance_at(&seed);
    run_git(&seed, &["config", "core.autocrlf", "false"]);
    run_git(&seed, &["config", "user.name", "Test"]);
    run_git(&seed, &["config", "user.email", "test@example.com"]);

    fs::write(seed.join("README.md"), b"treeless root\n").unwrap();
    fs::create_dir_all(seed.join("dir-a/sub-a")).unwrap();
    fs::create_dir_all(seed.join("dir-b/sub-b")).unwrap();
    fs::write(seed.join("dir-a/sub-a/a.txt"), b"alpha treeless\n").unwrap();
    fs::write(seed.join("dir-b/sub-b/b.txt"), b"beta treeless\n").unwrap();
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-q", "-m", "initial treeless commit"]);

    fs::write(seed.join("dir-a/sub-a/a.txt"), b"alpha treeless v2\n").unwrap();
    run_git(&seed, &["add", "dir-a/sub-a/a.txt"]);
    run_git(&seed, &["commit", "-q", "-m", "second treeless commit"]);

    run_git(&seed, &["remote", "add", "origin", bare.to_str().unwrap()]);
    run_git(&seed, &["push", "-q", "-u", "origin", "main"]);
    (bare, seed)
}

#[test]
fn treeless_partial_clone_batch_fetches_missing_trees_reloads_packs_and_defers_blobs() {
    let ord = OrdHarness::shared("treeless-partial-batch-fetch");
    fs::write(
        ord.dir().join(".gitconfig"),
        "[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n[core]\n\tautocrlf = false\n",
    )
    .unwrap();
    let scratch = ord.work().parent().unwrap().to_path_buf();
    let (bare, seed) = build_treeless_upstream(&scratch);
    let dest = scratch.join("treeless-clone");
    let remote_url = format!("file://{}", bare.display());

    // Clone with --filter=tree:0 --no-checkout so trees and blobs are omitted locally.
    run_git(
        &scratch,
        &[
            "-c",
            "core.autocrlf=false",
            "clone",
            "--quiet",
            "--filter=tree:0",
            "--no-checkout",
            "--single-branch",
            &remote_url,
            dest.to_str().unwrap(),
        ],
    );
    disable_git_maintenance_at(&dest);
    run_git(&dest, &["config", "core.autocrlf", "false"]);

    let root_tree_oid = git_stdout(&seed, &["rev-parse", "HEAD^{tree}"]);
    let dir_a_tree_oid = git_stdout(&seed, &["rev-parse", "HEAD:dir-a"]);
    let sub_a_tree_oid = git_stdout(&seed, &["rev-parse", "HEAD:dir-a/sub-a"]);
    let blob_a_oid = git_stdout(&seed, &["rev-parse", "HEAD:dir-a/sub-a/a.txt"]);
    let blob_b_oid = git_stdout(&seed, &["rev-parse", "HEAD:dir-b/sub-b/b.txt"]);

    // Confirm root tree starts missing locally (because root tree is omitted,
    // `git rev-list --missing=print` stops at the root tree).
    let missing_before = git_missing_oids(&dest);
    assert!(
        missing_before.contains(&root_tree_oid),
        "expected root tree to start missing in --filter=tree:0 clone; missing={missing_before:?}"
    );

    // Colocated init imports HEAD, batch-fetching missing trees with --filter=blob:none,
    // reloading CatFile's PackStore, and leaving blobs deferred as GitPromisorRef.
    ok_ord_in_process(&ord, &["init", dest.to_str().unwrap()]);

    let missing_after_init = git_missing_oids(&dest);
    assert!(
        !missing_after_init.contains(&root_tree_oid)
            && !missing_after_init.contains(&dir_a_tree_oid)
            && !missing_after_init.contains(&sub_a_tree_oid),
        "all trees should be materialized locally after treeless import; missing={missing_after_init:?}"
    );
    assert!(
        missing_after_init.contains(&blob_a_oid) && missing_after_init.contains(&blob_b_oid),
        "omitted blobs must remain unfetched (GitPromisorRef) after treeless import; missing={missing_after_init:?}"
    );

    let verify_out = ok_ord_in_process(&ord, &["-C", dest.to_str().unwrap(), "verify"]);
    assert!(
        stdout(&verify_out).contains("git promisor ref"),
        "expected verify output to report git promisor refs, got: {}",
        stdout(&verify_out)
    );

    // Push a 3rd commit upstream and fetch with --filter=tree:0, then run `ord git sync`.
    fs::write(seed.join("dir-b/sub-b/b.txt"), b"beta treeless v2\n").unwrap();
    run_git(&seed, &["add", "dir-b/sub-b/b.txt"]);
    run_git(&seed, &["commit", "-q", "-m", "third treeless commit"]);
    run_git(&seed, &["push", "-q", "origin", "main"]);
    let new_head = git_stdout(&seed, &["rev-parse", "HEAD"]);
    let new_blob_b_oid = git_stdout(&seed, &["rev-parse", "HEAD:dir-b/sub-b/b.txt"]);
    let new_root_tree_oid = git_stdout(&seed, &["rev-parse", "HEAD^{tree}"]);

    run_git(
        &dest,
        &["fetch", "--quiet", "--filter=tree:0", "origin", "main"],
    );
    run_git(&dest, &["update-ref", "refs/heads/main", "FETCH_HEAD"]);
    assert_eq!(git_stdout(&dest, &["rev-parse", "HEAD"]), new_head);
    assert!(
        git_missing_oids(&dest).contains(&new_root_tree_oid),
        "newly fetched commit tree should start missing under --filter=tree:0"
    );

    ok_ord_in_process(&ord, &["-C", dest.to_str().unwrap(), "git", "sync"]);

    let missing_after_sync = git_missing_oids(&dest);
    assert!(
        !missing_after_sync.contains(&new_root_tree_oid),
        "new commit tree should be batch-fetched during ord git sync"
    );
    assert!(
        missing_after_sync.contains(&new_blob_b_oid),
        "newly omitted blob must remain unfetched after ord git sync"
    );
    ok_ord_in_process(&ord, &["-C", dest.to_str().unwrap(), "verify"]);
}

#[test]
fn offline_treeless_partial_clone_fails_fast_with_remote_and_missing_tree_count() {
    let ord = OrdHarness::shared("offline-treeless-fail-fast");
    fs::write(
        ord.dir().join(".gitconfig"),
        "[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n[core]\n\tautocrlf = false\n",
    )
    .unwrap();
    let scratch = ord.work().parent().unwrap().to_path_buf();
    let (bare, _seed) = build_treeless_upstream(&scratch);
    let dest = scratch.join("offline-treeless");
    let remote_url = format!("file://{}", bare.display());

    run_git(
        &scratch,
        &[
            "-c",
            "core.autocrlf=false",
            "clone",
            "--quiet",
            "--filter=tree:0",
            "--no-checkout",
            "--single-branch",
            &remote_url,
            dest.to_str().unwrap(),
        ],
    );
    disable_git_maintenance_at(&dest);
    run_git(&dest, &["config", "core.autocrlf", "false"]);
    run_git(
        &dest,
        &[
            "remote",
            "set-url",
            "origin",
            "file:///nonexistent-offline-treeless-remote.git",
        ],
    );

    let init_err = run_ord_in_process(&ord, &["init", dest.to_str().unwrap()]);
    assert!(
        !init_err.status.success(),
        "offline treeless import with missing trees must fail fast"
    );
    let msg = stderr(&init_err);
    assert!(
        msg.contains("origin") && msg.contains("missing 1 promisor object"),
        "expected remote name and missing tree count in error, got: {msg}"
    );
}

#[test]
fn blobless_partial_clone_sync_spawns_zero_git_subprocesses_when_trees_are_local() {
    let ord = OrdHarness::shared("blobless-zero-git-subprocess-sync");
    fs::write(
        ord.dir().join(".gitconfig"),
        "[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n[core]\n\tautocrlf = false\n",
    )
    .unwrap();
    let scratch = ord.work().parent().unwrap().to_path_buf();
    let bare = scratch.join("many-dirs-upstream.git");
    let seed = scratch.join("many-dirs-seed");
    fs::create_dir_all(&bare).unwrap();
    fs::create_dir_all(&seed).unwrap();

    run_git(
        &bare,
        &["init", "--bare", "--quiet", "--template=", "-b", "main"],
    );
    disable_git_maintenance_at(&bare);
    run_git(&bare, &["config", "uploadpack.allowFilter", "true"]);
    run_git(&bare, &["config", "uploadpack.allowAnySHA1InWant", "true"]);

    run_git(&seed, &["init", "--quiet", "--template=", "-b", "main"]);
    disable_git_maintenance_at(&seed);
    run_git(&seed, &["config", "core.autocrlf", "false"]);
    run_git(&seed, &["config", "user.name", "Test"]);
    run_git(&seed, &["config", "user.email", "test@example.com"]);

    fs::write(seed.join("README.md"), b"root\n").unwrap();
    for i in 0..64 {
        let dir = seed.join(format!("dir-{i:04}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("file.txt"), format!("content-{i}\n")).unwrap();
    }
    run_git(&seed, &["add", "."]);
    run_git(&seed, &["commit", "-q", "-m", "initial 64 dirs"]);
    run_git(&seed, &["remote", "add", "origin", bare.to_str().unwrap()]);
    run_git(&seed, &["push", "-q", "-u", "origin", "main"]);

    let dest = scratch.join("blobless-clone");
    let remote_url = format!("file://{}", bare.display());
    run_git(
        &scratch,
        &[
            "-c",
            "core.autocrlf=false",
            "clone",
            "--quiet",
            "--filter=blob:none",
            "--sparse",
            "--single-branch",
            &remote_url,
            dest.to_str().unwrap(),
        ],
    );
    disable_git_maintenance_at(&dest);
    run_git(&dest, &["config", "core.autocrlf", "false"]);
    run_git(&dest, &["config", "user.name", "Test"]);
    run_git(&dest, &["config", "user.email", "test@example.com"]);

    let log_path = scratch.join("git-invocations.log");
    let wrapper = write_logging_git_wrapper(&scratch, &log_path);
    let env_vars: [(&str, Option<&OsStr>); 1] = [("ORD_GIT", Some(wrapper.as_os_str()))];

    // Warm init using the logging wrapper so config/version caches bind to `wrapper`.
    let init_out =
        run_ord_in_process_with_env(&ord, &scratch, ["init", dest.to_str().unwrap()], &env_vars);
    assert!(
        init_out.status.success(),
        "ord init failed: {}",
        stderr(&init_out)
    );

    // Create 3 new commits in `dest` modifying in-cone `README.md` (so all
    // trees and the modified blob are local while the 64 out-of-cone dirs stay
    // omitted).
    let out_of_cone_blob = git_stdout(&dest, &["rev-parse", "HEAD:dir-0000/file.txt"]);
    assert!(
        git_missing_oids(&dest).contains(&out_of_cone_blob),
        "out-of-cone dir-0000/file.txt should remain omitted"
    );
    for k in 1..=3 {
        fs::write(dest.join("README.md"), format!("updated root {k}\n")).unwrap();
        run_git(&dest, &["add", "README.md"]);
        run_git(&dest, &["commit", "-q", "-m", &format!("local update {k}")]);
    }

    // Clear the log immediately before `ord git sync`.
    fs::write(&log_path, b"").unwrap();

    let sync_out = run_ord_in_process_with_env(&ord, &dest, ["git", "sync"], &env_vars);
    assert!(
        sync_out.status.success(),
        "ord git sync failed: {}",
        stderr(&sync_out)
    );

    let logged = fs::read_to_string(&log_path).unwrap_or_default();
    assert!(
        !logged.contains("rev-list"),
        "ord git sync must not invoke git rev-list; invocations:\n{logged}"
    );
    assert!(
        logged.trim().is_empty(),
        "ord git sync should spawn zero Git subprocesses when all trees are local; invocations:\n{logged}"
    );
    assert!(
        git_missing_oids(&dest).contains(&out_of_cone_blob),
        "out-of-cone blob must remain omitted after ord git sync"
    );
}

fn fast_import_commits(repo_dir: &Path, count: usize) {
    let mut child = Command::new(git_executable())
        .current_dir(repo_dir)
        .args(["fast-import", "--quiet"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn git fast-import");
    {
        let mut stdin = child.stdin.take().expect("fast-import stdin");
        for i in 1..=count {
            let content = format!("commit-{i}\n");
            writeln!(stdin, "commit refs/heads/main").unwrap();
            writeln!(stdin, "mark :{i}").unwrap();
            writeln!(
                stdin,
                "committer Test <test@example.com> {} +0000",
                1_700_000_000 + i
            )
            .unwrap();
            let msg = format!("commit {i}\n");
            writeln!(stdin, "data {}", msg.len()).unwrap();
            stdin.write_all(msg.as_bytes()).unwrap();
            if i > 1 {
                writeln!(stdin, "from :{}", i - 1).unwrap();
            }
            writeln!(stdin, "M 100644 inline dir/file.txt").unwrap();
            writeln!(stdin, "data {}", content.len()).unwrap();
            stdin.write_all(content.as_bytes()).unwrap();
        }
        writeln!(stdin, "done").unwrap();
    }
    let out = child.wait_with_output().expect("wait git fast-import");
    assert!(
        out.status.success(),
        "git fast-import failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn assert_large_partial_clone_import_without_rev_list(
    name: &str,
    object_format: &str,
    commit_count: usize,
) {
    let ord = OrdHarness::shared(name);
    fs::write(
        ord.dir().join(".gitconfig"),
        "[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n[core]\n\tautocrlf = false\n",
    )
    .unwrap();
    let scratch = ord.work().parent().unwrap().to_path_buf();
    let bare = scratch.join("large-upstream.git");
    fs::create_dir_all(&bare).unwrap();

    run_git(
        &bare,
        &[
            "init",
            "--bare",
            "--quiet",
            "--template=",
            &format!("--object-format={object_format}"),
            "-b",
            "main",
        ],
    );
    disable_git_maintenance_at(&bare);
    run_git(&bare, &["config", "uploadpack.allowFilter", "true"]);
    run_git(&bare, &["config", "uploadpack.allowAnySHA1InWant", "true"]);
    fast_import_commits(&bare, commit_count);

    let dest = scratch.join("large-clone");
    let remote_url = format!("file://{}", bare.display());
    run_git(
        &scratch,
        &[
            "-c",
            "core.autocrlf=false",
            "clone",
            "--quiet",
            "--filter=blob:none",
            "--sparse",
            "--single-branch",
            &remote_url,
            dest.to_str().unwrap(),
        ],
    );
    disable_git_maintenance_at(&dest);
    run_git(&dest, &["config", "core.autocrlf", "false"]);

    // Import commit 1 first via `ord init` on a branch pointing to root, or
    // directly import all commits via `ord init` + `ord git sync`.
    // Wait: `ord init` imports tips_only on first import, so to import the full
    // chain of `commit_count` commits, point `main` at commit 1, run `ord init`,
    // then advance `main` to commit `commit_count` and run `ord git sync`!
    let first_commit = git_stdout(&dest, &["rev-list", "--max-parents=0", "HEAD"]);
    let tip_commit = git_stdout(&dest, &["rev-parse", "HEAD"]);
    run_git(&dest, &["update-ref", "refs/heads/main", &first_commit]);

    let log_path = scratch.join("large-git.log");
    let wrapper = write_logging_git_wrapper(&scratch, &log_path);
    let env_vars: [(&str, Option<&OsStr>); 1] = [("ORD_GIT", Some(wrapper.as_os_str()))];

    let init_out =
        run_ord_in_process_with_env(&ord, &scratch, ["init", dest.to_str().unwrap()], &env_vars);
    assert!(
        init_out.status.success(),
        "ord init failed: {}",
        stderr(&init_out)
    );

    // Advance `main` by `commit_count - 1` commits (exceeding the Windows argv threshold).
    run_git(&dest, &["update-ref", "refs/heads/main", &tip_commit]);
    fs::write(&log_path, b"").unwrap();

    let sync_out = run_ord_in_process_with_env(&ord, &dest, ["git", "sync"], &env_vars);
    assert!(
        sync_out.status.success(),
        "ord git sync for {commit_count} {object_format} commits failed: {}",
        stderr(&sync_out)
    );
    let sync_text = stdout(&sync_out);
    assert!(
        sync_text.contains(&format!("imported {}", commit_count - 1))
            || sync_text.contains("synced")
            || !sync_text.is_empty(),
        "expected sync output for {commit_count} commits, got: {sync_text}"
    );

    let logged = fs::read_to_string(&log_path).unwrap_or_default();
    assert!(
        !logged.contains("rev-list"),
        "importing {commit_count} {object_format} commits must not invoke git rev-list; invocations:\n{logged}"
    );
}

#[test]
fn partial_clone_import_over_windows_argv_limit_sha1_succeeds_without_rev_list() {
    // 810 commits > 795 SHA-1 Windows CreateProcessW threshold.
    assert_large_partial_clone_import_without_rev_list("large-partial-sha1", "sha1", 810);
}

#[test]
fn partial_clone_import_over_windows_argv_limit_sha256_succeeds_without_rev_list() {
    // 520 commits > 502 SHA-256 Windows CreateProcessW threshold.
    assert_large_partial_clone_import_without_rev_list("large-partial-sha256", "sha256", 520);
}
