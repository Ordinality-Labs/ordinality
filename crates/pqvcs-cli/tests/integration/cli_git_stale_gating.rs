use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use crate::cli_git_colocate::git_ok;
use crate::git_commands::{run_ord, setup_colocated_with_bare_remote};
use pqvcs_cli_test_support::git::git_stdin;

fn snapshot_tree(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
        let mut entries: Vec<_> = fs::read_dir(dir).unwrap().map(Result::unwrap).collect();
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let path = entry.path();
            let rel = path.strip_prefix(base).unwrap().to_path_buf();
            if entry.file_type().unwrap().is_dir() {
                walk(base, &path, out);
            } else {
                out.push((rel, fs::read(&path).unwrap()));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out
}

#[test]
fn gated_readonly_commands_emit_empty_stderr_when_git_has_drifted_and_interactive_commands_warn() {
    let (ord, _bare, _peer) = setup_colocated_with_bare_remote("stale-gating-100-refs");

    fs::write(ord.work().join("note.txt"), b"hello world\n").unwrap();
    let save = run_ord(&ord, &["save", "-m", "initial"]);
    assert!(save.status.success(), "{save:?}");

    // Create 100 loose refs and sync so `.ord/git/ref-state-cache` is populated.
    let mut ref_commands = String::with_capacity(100 * 32);
    for i in 0..100 {
        writeln!(ref_commands, "create refs/heads/b-{i:03} HEAD").unwrap();
    }
    let update = git_stdin(&ord, ["update-ref", "--stdin"], ref_commands.as_bytes());
    assert!(
        update.status.success(),
        "git update-ref --stdin failed: {update:?}"
    );
    let sync = run_ord(&ord, &["git", "sync"]);
    assert!(sync.status.success(), "{sync:?}");
    assert!(
        ord.work()
            .join(".ord")
            .join("git")
            .join("ref-state-cache")
            .is_file(),
        "ord git sync must write .ord/git/ref-state-cache"
    );

    // Wait past the sub-second racy-timestamp quantum and refresh cache with a no-op sync.
    let settle_ms = if cfg!(windows) { 80 } else { 15 };
    thread::sleep(Duration::from_millis(settle_ms));
    let warm_sync = run_ord(&ord, &["git", "sync"]);
    assert!(warm_sync.status.success(), "{warm_sync:?}");

    let ord_before_warm = snapshot_tree(&ord.work().join(".ord"));
    let git_before_warm = snapshot_tree(&ord.work().join(".git"));

    // Warm synced interactive commands emit no stale warning and do not mutate `.ord/` or `.git/`.
    for args in [
        &["log", "-n", "1"][..],
        &["file", "list"][..],
        &["who", "note.txt"][..],
        &["git", "push", "--dry-run"][..],
        &["git", "mapping", "--json"][..],
    ] {
        let out = run_ord(&ord, args);
        assert!(out.status.success(), "{args:?}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.is_empty(), "{args:?} unexpected stderr: {stderr}");
        if args == ["git", "mapping", "--json"] {
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                !stdout.contains("colocated Git state has moved since the last sync"),
                "warm mapping --json should have no stale warning: {stdout}"
            );
        }
    }
    assert_eq!(snapshot_tree(&ord.work().join(".ord")), ord_before_warm);
    assert_eq!(snapshot_tree(&ord.work().join(".git")), git_before_warm);

    // Mutate Git directly so colocated Git has drifted.
    fs::write(ord.work().join("note.txt"), b"direct git edit\n").unwrap();
    git_ok(&ord, &["add", "note.txt"]);
    git_ok(&ord, &["commit", "-q", "-m", "direct git commit"]);

    let ord_before_drift = snapshot_tree(&ord.work().join(".ord"));
    let git_before_drift = snapshot_tree(&ord.work().join(".git"));

    // Gated commands (`--json` without JSON warnings, `-q`, `--ops`, and key-only `who`) must emit empty stderr.
    for args in [
        &["log", "-n", "1", "--json"][..],
        &["log", "-n", "1", "-q"][..],
        &["log", "--ops", "-n", "1", "--json"][..],
        &["log", "--ops", "-n", "1"][..],
        &["file", "list", "--json"][..],
        &["file", "show", "note.txt", "-q"][..],
        &["file", "annotate", "note.txt", "--json"][..],
        &["file", "search", "hello", "--json"][..],
        &["who"][..],
        &["who", "--json"][..],
        &["who", "note.txt", "--json"][..],
        &["who", "-q"][..],
        &["git", "mapping", "-q"][..],
        &["git", "push", "--dry-run", "--json"][..],
        &["git", "push", "--dry-run", "-q"][..],
    ] {
        let out = run_ord(&ord, args);
        assert!(out.status.success(), "{args:?}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.is_empty(),
            "gated command {args:?} must emit empty stderr even when drifted, got: {stderr}"
        );
    }

    // Interactive commands and `ord git mapping --json` still report drift accurately.
    for args in [
        &["log", "-n", "1"][..],
        &["file", "list"][..],
        &["who", "note.txt"][..],
        &["git", "push", "--dry-run"][..],
        &["git", "mapping"][..],
        &["git", "mapping", "--json"][..],
    ] {
        let out = run_ord(&ord, args);
        assert!(out.status.success(), "{args:?}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        if args == ["git", "mapping", "--json"] {
            assert!(stderr.is_empty(), "{args:?} stderr must be empty: {stderr}");
            assert!(
                stdout.contains("colocated Git state has moved since the last sync"),
                "mapping --json must include stale warning in JSON warnings: {stdout}"
            );
        } else {
            assert!(
                stderr.contains("colocated Git state has moved since the last sync"),
                "interactive {args:?} must warn on stderr: {stderr}"
            );
        }
    }

    assert_eq!(snapshot_tree(&ord.work().join(".ord")), ord_before_drift);
    assert_eq!(snapshot_tree(&ord.work().join(".git")), git_before_drift);
}

#[test]
fn status_on_unsaved_colocated_repo_does_not_rewrite_ref_state_cache_while_save_refreshes_it() {
    let (ord, _bare, _peer) = setup_colocated_with_bare_remote("status-nowrite-ref-cache");

    fs::write(ord.work().join("note.txt"), b"initial\n").unwrap();
    let save = run_ord(&ord, &["save", "-m", "initial"]);
    assert!(save.status.success(), "{save:?}");

    let cache_path = ord.work().join(".ord").join("git").join("ref-state-cache");
    assert!(
        cache_path.is_file(),
        "ord save must populate ref-state-cache"
    );

    // Create an unsaved working-copy change and settle ref-state-cache.
    fs::write(ord.work().join("note.txt"), b"unsaved edit\n").unwrap();
    let settle_ms = if cfg!(windows) { 80 } else { 15 };
    thread::sleep(Duration::from_millis(settle_ms));
    let warm = run_ord(&ord, &["status", "--json"]);
    assert!(warm.status.success(), "{warm:?}");

    let cache_before = fs::read(&cache_path).unwrap();
    #[cfg(unix)]
    let ino_before = {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(&cache_path).unwrap().ino()
    };

    // Repeated `ord status --json` on an unsaved working copy hits AttemptOutcome::NoWrite
    // and must NOT rewrite `.ord/git/ref-state-cache`.
    thread::sleep(Duration::from_millis(settle_ms));
    let status = run_ord(&ord, &["status", "--json"]);
    assert!(status.status.success(), "{status:?}");
    assert_eq!(
        fs::read(&cache_path).unwrap(),
        cache_before,
        "ord status on NoWrite must not rewrite .ord/git/ref-state-cache"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            fs::metadata(&cache_path).unwrap().ino(),
            ino_before,
            "ord status on NoWrite must not atomically replace .ord/git/ref-state-cache"
        );
    }

    // Saving exports a new Git commit (`AttemptOutcome::Written`) and must refresh the cache.
    let save2 = run_ord(&ord, &["save", "-m", "second"]);
    assert!(save2.status.success(), "{save2:?}");
    assert_ne!(
        fs::read(&cache_path).unwrap(),
        cache_before,
        "ord save (AttemptOutcome::Written) must refresh .ord/git/ref-state-cache"
    );
}

#[test]
fn updating_and_deleting_peeled_annotated_tag_after_settled_cache_hit_import_succeeds() {
    let (ord, _bare, _peer) = setup_colocated_with_bare_remote("annotated-tag-cache-hit");

    fs::write(
        ord.work().join("annotated_tag_test.txt"),
        b"first-content\n",
    )
    .unwrap();
    let save1 = run_ord(&ord, &["save", "-m", "first"]);
    assert!(save1.status.success(), "{save1:?}");
    let first_sha = String::from_utf8(git_ok(&ord, &["rev-parse", "HEAD"]))
        .unwrap()
        .trim()
        .to_owned();

    fs::write(
        ord.work().join("annotated_tag_test.txt"),
        b"second-content\n",
    )
    .unwrap();
    let save2 = run_ord(&ord, &["save", "-m", "second"]);
    assert!(save2.status.success(), "{save2:?}");
    let second_sha = String::from_utf8(git_ok(&ord, &["rev-parse", "HEAD"]))
        .unwrap()
        .trim()
        .to_owned();
    assert_ne!(first_sha, second_sha);

    // Create two peeled annotated tags pointing at the first commit and sync.
    git_ok(
        &ord,
        &["tag", "-a", "v1.0", "-m", "release v1.0", &first_sha],
    );
    git_ok(
        &ord,
        &["tag", "-a", "v2.0", "-m", "release v2.0", &first_sha],
    );
    assert_eq!(
        String::from_utf8(git_ok(&ord, &["cat-file", "-t", "refs/tags/v1.0"]))
            .unwrap()
            .trim(),
        "tag"
    );
    let sync = run_ord(&ord, &["git", "sync"]);
    assert!(sync.status.success(), "{sync:?}");

    // Settle `.ord/git/ref-state-cache` so the next write command takes the cache-hit import path.
    let settle_ms = if cfg!(windows) { 80 } else { 15 };
    thread::sleep(Duration::from_millis(settle_ms));
    let warm = run_ord(&ord, &["git", "sync"]);
    assert!(warm.status.success(), "{warm:?}");

    // 1. Update peeled annotated tag `v1.0` to point at `main` (`second_sha`) after cache-hit import.
    let update = run_ord(&ord, &["tag", "set", "--force", "-r", "main", "v1.0"]);
    assert!(update.status.success(), "{update:?}");
    let v1_after = String::from_utf8(git_ok(&ord, &["rev-parse", "refs/tags/v1.0^{commit}"]))
        .unwrap()
        .trim()
        .to_owned();
    assert_eq!(v1_after, second_sha);

    // Re-settle cache before deleting `v2.0`.
    thread::sleep(Duration::from_millis(settle_ms));
    let warm2 = run_ord(&ord, &["git", "sync"]);
    assert!(warm2.status.success(), "{warm2:?}");

    // 2. Delete peeled annotated tag `v2.0` after cache-hit import.
    let delete = run_ord(&ord, &["tag", "delete", "v2.0"]);
    assert!(delete.status.success(), "{delete:?}");
    let refs_out = String::from_utf8(git_ok(&ord, &["tag", "-l"])).unwrap();
    assert!(
        !refs_out.lines().any(|line| line.trim() == "v2.0"),
        "v2.0 should be deleted from Git, got: {refs_out}"
    );
}

#[test]
fn save_and_branch_create_write_settled_ref_state_cache_for_readonly_status_and_log() {
    let (ord, _bare, _peer) = setup_colocated_with_bare_remote("settled-export-cache");

    fs::write(ord.work().join("note.txt"), b"initial\n").unwrap();
    let save1 = run_ord(&ord, &["save", "-m", "initial"]);
    assert!(save1.status.success(), "{save1:?}");

    for i in 0..20 {
        git_ok(&ord, &["branch", &format!("b-{i:02}")]);
    }
    let sync = run_ord(&ord, &["git", "sync"]);
    assert!(sync.status.success(), "{sync:?}");

    let cache_path = ord.work().join(".ord").join("git").join("ref-state-cache");

    // 1. `ord save` (staged atomic export) must immediately leave a settled cache.
    fs::write(ord.work().join("note.txt"), b"after save\n").unwrap();
    let save2 = run_ord(&ord, &["save", "-m", "after save"]);
    assert!(save2.status.success(), "{save2:?}");

    let cache_after_save = fs::read(&cache_path).unwrap();
    let written_ns_after_save = u64::from_le_bytes(cache_after_save[8..16].try_into().unwrap());
    assert_ne!(
        written_ns_after_save, 0,
        "ord save must write a settled ref-state-cache (non-zero written_ns)"
    );

    let ord_before_ro = snapshot_tree(&ord.work().join(".ord"));
    let git_before_ro = snapshot_tree(&ord.work().join(".git"));
    for args in [&["status", "--no-snapshot"][..], &["log", "-n", "3"][..]] {
        let out = run_ord(&ord, args);
        assert!(out.status.success(), "{args:?}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.is_empty(), "{args:?} unexpected stderr: {stderr}");
    }
    assert_eq!(snapshot_tree(&ord.work().join(".ord")), ord_before_ro);
    assert_eq!(snapshot_tree(&ord.work().join(".git")), git_before_ro);

    // 2. `ord branch create` (standalone atomic export) must also leave a settled cache.
    let branch_create = run_ord(&ord, &["branch", "create", "feature-settled"]);
    assert!(branch_create.status.success(), "{branch_create:?}");

    let cache_after_branch = fs::read(&cache_path).unwrap();
    assert_ne!(
        cache_after_branch, cache_after_save,
        "ord branch create must refresh ref-state-cache"
    );
    let written_ns_after_branch = u64::from_le_bytes(cache_after_branch[8..16].try_into().unwrap());
    assert_ne!(
        written_ns_after_branch, 0,
        "ord branch create must write a settled ref-state-cache (non-zero written_ns)"
    );

    let ord_before_ro2 = snapshot_tree(&ord.work().join(".ord"));
    let git_before_ro2 = snapshot_tree(&ord.work().join(".git"));
    for args in [&["status", "--no-snapshot"][..], &["log", "-n", "3"][..]] {
        let out = run_ord(&ord, args);
        assert!(out.status.success(), "{args:?}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.is_empty(), "{args:?} unexpected stderr: {stderr}");
    }
    assert_eq!(snapshot_tree(&ord.work().join(".ord")), ord_before_ro2);
    assert_eq!(snapshot_tree(&ord.work().join(".git")), git_before_ro2);

    // 3. Direct external Git mutation still invalidates the settled cache and warns.
    git_ok(&ord, &["branch", "external-drift"]);
    let ord_before_drift = snapshot_tree(&ord.work().join(".ord"));
    let git_before_drift = snapshot_tree(&ord.work().join(".git"));
    let log_drifted = run_ord(&ord, &["log", "-n", "3"]);
    assert!(log_drifted.status.success(), "{log_drifted:?}");
    let stderr = String::from_utf8_lossy(&log_drifted.stderr);
    assert!(
        stderr.contains("colocated Git state has moved since the last sync"),
        "expected stale warning after external Git mutation, got: {stderr}"
    );
    assert_eq!(snapshot_tree(&ord.work().join(".ord")), ord_before_drift);
    assert_eq!(snapshot_tree(&ord.work().join(".git")), git_before_drift);
}
