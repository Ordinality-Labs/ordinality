use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli::repo::{LockMode, Repo};

use crate::cli_git_colocate::{git_ok, ok, ord_command};
use crate::git_commands::{run_ord, setup_colocated_with_bare_remote};

fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                walk(base, &path, out);
            } else {
                let rel = path.strip_prefix(base).unwrap().to_path_buf();
                out.insert(rel, fs::read(&path).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

#[test]
fn git_push_dry_run_is_readonly_holds_read_lock_and_reports_unexported_stack_branches() {
    let (ord, _bare, _peer) = setup_colocated_with_bare_remote("git-push-dry-run-readonly");

    // Create and push a feature branch so refs/heads/feat-unexported matches
    // refs/remotes/origin/feat-unexported.
    git_ok(&ord, &["checkout", "-q", "-b", "feat-unexported"]);
    fs::write(ord.work().join("feat.txt"), b"v1\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "feat v1"]));
    ok(ord_command(
        &ord,
        &["git", "push", "-u", "origin", "feat-unexported"],
    ));

    // Record a new Ordinality commit on feat-unexported without exporting it to Git,
    // leaving refs/heads/feat-unexported equal to refs/remotes/origin/feat-unexported.
    fs::write(ord.work().join("feat.txt"), b"v2 unexported\n").unwrap();
    let mut save = ord_command(&ord, &["save", "-m", "feat v2 unexported"]);
    save.env("ORD_GIT", ord.dir().join("missing-git"));
    ok(save);

    // Remove config-cache to also verify --dry-run does not rewrite derived caches.
    let config_cache = ord.work().join(".ord/git/config-cache");
    if config_cache.exists() {
        fs::remove_file(&config_cache).unwrap();
    }

    let ord_dir = ord.work().join(".ord");
    let git_dir = ord.work().join(".git");
    let ord_before = snapshot_tree(&ord_dir);
    let git_before = snapshot_tree(&git_dir);

    // Hold a shared read lock concurrently to verify --dry-run / -n acquire LockMode::Read.
    let read_lock = Repo::open(&ord.work(), LockMode::Read).unwrap();
    for flag in ["--dry-run", "-n"] {
        let single = run_ord(&ord, &["git", "push", flag]);
        assert!(single.status.success(), "{flag}: {single:?}");
        let single_stdout = String::from_utf8_lossy(&single.stdout);
        assert_eq!(single_stdout, "Would push feat-unexported to origin.\n");
        assert!(!single_stdout.contains("Exported "), "{single_stdout}");

        let stack = run_ord(&ord, &["git", "push", "--stack", flag]);
        assert!(stack.status.success(), "--stack {flag}: {stack:?}");
        let stack_stdout = String::from_utf8_lossy(&stack.stdout);
        assert_eq!(
            stack_stdout,
            "Would push feat-unexported to origin (--force-with-lease).\n"
        );
        assert!(!stack_stdout.contains("Exported "), "{stack_stdout}");
    }
    drop(read_lock);

    assert_eq!(
        snapshot_tree(&ord_dir),
        ord_before,
        "ord git push --dry-run must not mutate .ord/"
    );
    assert_eq!(
        snapshot_tree(&git_dir),
        git_before,
        "ord git push --dry-run must not mutate .git/"
    );

    // Advance Git directly so colocated Git is stale, and verify --dry-run warns
    // on stderr without mutating .ord/ or .git/.
    fs::write(ord.work().join("direct-git.txt"), b"direct\n").unwrap();
    git_ok(&ord, &["add", "direct-git.txt"]);
    git_ok(&ord, &["commit", "-q", "-m", "direct git commit"]);
    let ord_stale_before = snapshot_tree(&ord_dir);
    let git_stale_before = snapshot_tree(&git_dir);

    let read_lock = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let stale_preview = run_ord(&ord, &["git", "push", "--dry-run"]);
    drop(read_lock);
    assert!(stale_preview.status.success(), "{stale_preview:?}");
    let stale_stderr = String::from_utf8_lossy(&stale_preview.stderr);
    assert!(
        stale_stderr.contains("colocated Git state has moved since the last sync"),
        "expected staleness warning on stderr:\n{stale_stderr}"
    );
    let stale_stdout = String::from_utf8_lossy(&stale_preview.stdout);
    assert_eq!(stale_stdout, "Would push feat-unexported to origin.\n");
    assert_eq!(snapshot_tree(&ord_dir), ord_stale_before);
    assert_eq!(snapshot_tree(&git_dir), git_stale_before);
}

#[cfg(unix)]
#[test]
fn warm_git_push_stack_dry_run_and_pull_dry_run_spawn_zero_git_processes() {
    use std::os::unix::fs::PermissionsExt;

    let (ord, _bare, _peer) = setup_colocated_with_bare_remote("git-push-pull-zero-spawn");

    git_ok(&ord, &["checkout", "-q", "-b", "feat-1"]);
    fs::write(ord.work().join("f1.txt"), b"v1\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "feat 1"]));
    ok(ord_command(
        &ord,
        &["git", "push", "-u", "origin", "feat-1"],
    ));

    git_ok(&ord, &["checkout", "-q", "-b", "feat-2"]);
    fs::write(ord.work().join("f2.txt"), b"v2\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "feat 2"]));

    // Build an ORD_GIT wrapper that forwards to real git until `marker` exists.
    let real_git = pqvcs_cli_git::git::binary::Git::find(&ord.work())
        .unwrap()
        .exe()
        .to_path_buf();
    let marker = ord.dir().join("arm-no-git");
    let wrapper = ord.dir().join("git-wrapper.sh");
    fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\nif [ -e \"{}\" ]; then\n  echo \"unexpected git spawn: $*\" >&2\n  exit 42\nfi\nexec \"{}\" \"$@\"\n",
            marker.display(),
            real_git.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();

    // Warm config-cache with the wrapper executable.
    let warm = ord_command(&ord, &["git", "sync"])
        .env("ORD_GIT", &wrapper)
        .output()
        .unwrap();
    assert!(warm.status.success(), "{warm:?}");

    // Arm the kill-switch: any git subprocess spawn fails with exit 42.
    fs::write(&marker, b"1").unwrap();

    let push_dry = ord_command(&ord, &["git", "push", "--stack", "--dry-run"])
        .env("ORD_GIT", &wrapper)
        .output()
        .unwrap();
    assert!(
        push_dry.status.success(),
        "warm ord git push --stack --dry-run must spawn zero git processes:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&push_dry.stdout),
        String::from_utf8_lossy(&push_dry.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&push_dry.stdout),
        "Would push feat-2 to origin (--force-with-lease).\n"
    );

    let pull_dry = ord_command(&ord, &["git", "pull", "--dry-run"])
        .env("ORD_GIT", &wrapper)
        .output()
        .unwrap();
    assert!(
        pull_dry.status.success(),
        "warm ord git pull --dry-run must spawn zero git processes:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&pull_dry.stdout),
        String::from_utf8_lossy(&pull_dry.stderr)
    );
}

fn git_in(dir: &Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Peer")
        .env("GIT_AUTHOR_EMAIL", "peer@example.com")
        .env("GIT_COMMITTER_NAME", "Peer")
        .env("GIT_COMMITTER_EMAIL", "peer@example.com")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed in {}: {}",
        args,
        dir.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

#[test]
fn git_push_stack_from_lowest_branch_pushes_rebased_descendants_in_topological_order() {
    let (ord, bare, _peer) = setup_colocated_with_bare_remote("git-push-stack-bidirectional");

    // Create an unrelated sibling branch off main to ensure it is NOT included.
    ok(ord_command(&ord, &["switch", "-c", "unrelated-branch"]));
    fs::write(ord.work().join("unrelated.txt"), b"unrelated\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "unrelated work"]));

    // Build a 3-branch stack on top of main: main -> feat-1 -> feat-2 -> feat-3.
    ok(ord_command(&ord, &["switch", "main"]));
    ok(ord_command(&ord, &["switch", "-c", "feat-1"]));
    fs::write(ord.work().join("f1.txt"), b"f1 v1\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "feat 1 v1"]));

    ok(ord_command(&ord, &["switch", "-c", "feat-2"]));
    fs::write(ord.work().join("f2.txt"), b"f2 v1\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "feat 2 v1"]));

    ok(ord_command(&ord, &["switch", "-c", "feat-3"]));
    fs::write(ord.work().join("f3.txt"), b"f3 v1\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "feat 3 v1"]));

    // Initial push of the stack from the top branch.
    ok(ord_command(&ord, &["git", "push", "--stack"]));

    // Now switch to the LOWEST branch (feat-1), update it, and rebase feat-2 (+ descendant feat-3).
    ok(ord_command(&ord, &["switch", "feat-1"]));
    fs::write(ord.work().join("f1.txt"), b"f1 v2 review fix\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "feat 1 v2"]));
    ok(ord_command(
        &ord,
        &["rebase", "-s", "feat-2", "-d", "feat-1"],
    ));

    // Dry-run JSON from lowest branch must list all 3 branches in bottom-up topological order
    // without modifying .ord/, .git/, or bare remote.
    let ord_before = snapshot_tree(&ord.work().join(".ord"));
    let git_before = snapshot_tree(&ord.work().join(".git"));
    let bare_before = snapshot_tree(&bare);

    let dry_json = ok(ord_command(
        &ord,
        &["git", "push", "--stack", "--dry-run", "--json"],
    ));
    let dry_stdout = String::from_utf8_lossy(&dry_json.stdout);
    assert!(
        dry_stdout.contains("\"schema\":\"pqvcs/git-push/v1\""),
        "{dry_stdout}"
    );
    assert!(dry_stdout.contains("\"dry_run\":true"), "{dry_stdout}");
    assert!(
        dry_stdout.contains("\"refspecs\":[\"feat-1\",\"feat-2\",\"feat-3\"]"),
        "expected bottom-up bidirectional stack refspecs, got: {dry_stdout}"
    );
    assert!(
        !dry_stdout.contains("unrelated-branch"),
        "unrelated branch must be excluded: {dry_stdout}"
    );
    assert_eq!(snapshot_tree(&ord.work().join(".ord")), ord_before);
    assert_eq!(snapshot_tree(&ord.work().join(".git")), git_before);
    assert_eq!(snapshot_tree(&bare), bare_before);

    // Real push from lowest branch pushes all 3 branches in topological order and syncs refs.
    let push_out = ok(ord_command(&ord, &["git", "push", "--stack"]));
    let push_stdout = String::from_utf8_lossy(&push_out.stdout);
    assert!(
        push_stdout.contains("Pushed feat-1, feat-2, feat-3 to origin (--force-with-lease)"),
        "{push_stdout}"
    );

    for branch in ["feat-1", "feat-2", "feat-3"] {
        let local_oid = git_in(&ord.work(), &["rev-parse", &format!("refs/heads/{branch}")]);
        let bare_oid = git_in(&bare, &["rev-parse", &format!("refs/heads/{branch}")]);
        assert_eq!(local_oid, bare_oid, "bare {branch} must match local");
        let log_remote = ok(ord_command(
            &ord,
            &["log", "-r", &format!("origin/{branch}")],
        ));
        let log_stderr = String::from_utf8_lossy(&log_remote.stderr);
        assert!(
            !log_stderr.contains("colocated Git state has moved"),
            "remote tracking ref for {branch} should be synced: {log_stderr}"
        );
    }
    // Unrelated branch was not pushed.
    let unrelated_bare = std::process::Command::new("git")
        .args(["rev-parse", "--verify", "refs/heads/unrelated-branch"])
        .current_dir(&bare)
        .output()
        .unwrap();
    assert!(!unrelated_bare.status.success());
}

#[test]
fn git_push_tags_and_delete_succeed_and_validate_leading_hyphens() {
    let (ord, bare, _peer) = setup_colocated_with_bare_remote("git-push-tags-delete");

    // Create a tag and push it with `ord git push --tags`.
    git_ok(&ord, &["tag", "v1.0.0"]);
    let tags_dry = ok(ord_command(&ord, &["git", "push", "--tags", "--dry-run"]));
    assert_eq!(
        String::from_utf8_lossy(&tags_dry.stdout),
        "Would push tags to origin.\n"
    );
    let tags_out = ok(ord_command(&ord, &["git", "push", "--tags"]));
    let tags_stdout = String::from_utf8_lossy(&tags_out.stdout);
    assert!(
        tags_stdout.contains("Pushed tags to origin"),
        "{tags_stdout}"
    );
    let bare_tag = git_in(&bare, &["rev-parse", "refs/tags/v1.0.0"]);
    let local_tag = git_in(&ord.work(), &["rev-parse", "refs/tags/v1.0.0"]);
    assert_eq!(bare_tag, local_tag);

    // Push a temporary branch, then delete it on remote with `ord git push --delete`.
    ok(ord_command(&ord, &["switch", "-c", "temp-remote"]));
    fs::write(ord.work().join("tmp.txt"), b"temp\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "temp commit"]));
    ok(ord_command(
        &ord,
        &["git", "push", "-u", "origin", "temp-remote"],
    ));
    assert!(!git_in(&bare, &["rev-parse", "refs/heads/temp-remote"]).is_empty());

    let del_dry = ok(ord_command(
        &ord,
        &["git", "push", "--delete", "temp-remote", "--dry-run"],
    ));
    assert_eq!(
        String::from_utf8_lossy(&del_dry.stdout),
        "Would delete temp-remote on origin.\n"
    );

    let del_out = ok(ord_command(
        &ord,
        &["git", "push", "--delete", "temp-remote"],
    ));
    let del_stdout = String::from_utf8_lossy(&del_out.stdout);
    assert!(
        del_stdout.contains("Deleted temp-remote on origin"),
        "{del_stdout}"
    );
    let bare_check = std::process::Command::new("git")
        .args(["rev-parse", "--verify", "refs/heads/temp-remote"])
        .current_dir(&bare)
        .output()
        .unwrap();
    assert!(
        !bare_check.status.success(),
        "remote branch temp-remote should be deleted on bare remote"
    );

    // Leading-hyphen rejection is preserved for remote/refspec/delete args.
    let bad_remote = run_ord(&ord, &["git", "push", "--", "-evil"]);
    assert!(!bad_remote.status.success());
    let bad_del = run_ord(&ord, &["git", "push", "--delete=-evil"]);
    assert!(!bad_del.status.success());
}

#[test]
fn git_pull_stack_restacks_attached_and_detached_head_and_preserves_conflicts() {
    let (ord, _bare, peer) = setup_colocated_with_bare_remote("git-pull-stack");

    // Build a 2-branch stack: main -> feat-1 -> feat-2.
    ok(ord_command(&ord, &["switch", "-c", "feat-1"]));
    fs::write(ord.work().join("f1.txt"), b"feat-1\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "feat 1"]));

    ok(ord_command(&ord, &["switch", "-c", "feat-2"]));
    fs::write(ord.work().join("f2.txt"), b"feat-2\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "feat 2"]));

    // Switch back to lower branch feat-1.
    ok(ord_command(&ord, &["switch", "feat-1"]));

    // Advance upstream main on peer.
    fs::write(peer.join("trunk1.txt"), b"trunk commit 1\n").unwrap();
    git_in(&peer, &["add", "trunk1.txt"]);
    git_in(&peer, &["commit", "-q", "-m", "trunk advance 1"]);
    git_in(&peer, &["push", "-q", "origin", "main"]);
    let peer_main_1 = git_in(&peer, &["rev-parse", "refs/heads/main"]);

    // Run `ord git pull --stack` while attached to feat-1.
    let pull_attached = ok(ord_command(&ord, &["git", "pull", "--stack"]));
    let pull_stdout = String::from_utf8_lossy(&pull_attached.stdout);
    assert!(
        pull_stdout.contains("Restacked 2 branches onto origin/main"),
        "{pull_stdout}"
    );
    assert_eq!(
        git_in(&ord.work(), &["rev-parse", "refs/heads/main"]),
        peer_main_1
    );
    // Both feat-1 and feat-2 must descend from peer_main_1.
    git_in(
        &ord.work(),
        &[
            "merge-base",
            "--is-ancestor",
            &peer_main_1,
            "refs/heads/feat-1",
        ],
    );
    git_in(
        &ord.work(),
        &[
            "merge-base",
            "--is-ancestor",
            "refs/heads/feat-1",
            "refs/heads/feat-2",
        ],
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("trunk1.txt")).unwrap(),
        "trunk commit 1\n"
    );

    // Undo reverses the single signed REBASE operation cleanly.
    ok(ord_command(&ord, &["undo"]));
    assert!(!ord.work().join("trunk1.txt").exists());
    // Redo restores it.
    ok(ord_command(&ord, &["redo"]));
    assert!(ord.work().join("trunk1.txt").exists());

    // Now detach HEAD at feat-1 and advance upstream main again.
    git_ok(&ord, &["checkout", "-q", "--detach", "feat-1"]);
    fs::write(peer.join("trunk2.txt"), b"trunk commit 2\n").unwrap();
    git_in(&peer, &["add", "trunk2.txt"]);
    git_in(&peer, &["commit", "-q", "-m", "trunk advance 2"]);
    git_in(&peer, &["push", "-q", "origin", "main"]);
    let peer_main_2 = git_in(&peer, &["rev-parse", "refs/heads/main"]);

    let pull_detached = ok(ord_command(&ord, &["git", "pull", "--stack"]));
    let pull_det_stdout = String::from_utf8_lossy(&pull_detached.stdout);
    assert!(
        pull_det_stdout.contains("Restacked 2 branches onto origin/main"),
        "{pull_det_stdout}"
    );
    assert_eq!(
        git_in(&ord.work(), &["rev-parse", "refs/heads/main"]),
        peer_main_2
    );
    git_in(
        &ord.work(),
        &[
            "merge-base",
            "--is-ancestor",
            &peer_main_2,
            "refs/heads/feat-1",
        ],
    );
    git_in(
        &ord.work(),
        &[
            "merge-base",
            "--is-ancestor",
            "refs/heads/feat-1",
            "refs/heads/feat-2",
        ],
    );
    assert_eq!(
        fs::read_to_string(ord.work().join("trunk2.txt")).unwrap(),
        "trunk commit 2\n"
    );

    // Conflict-preserving pull --stack: edit f1.txt on peer main to conflict with feat-1.
    fs::write(peer.join("f1.txt"), b"trunk conflicting f1\n").unwrap();
    git_in(&peer, &["add", "f1.txt"]);
    git_in(&peer, &["commit", "-q", "-m", "conflicting trunk edit"]);
    git_in(&peer, &["push", "-q", "origin", "main"]);

    let pull_conflict = ok(ord_command(&ord, &["git", "pull", "--stack"]));
    let conflict_stdout = String::from_utf8_lossy(&pull_conflict.stdout);
    assert!(
        conflict_stdout.contains("conflict"),
        "expected conflict summary in output: {conflict_stdout}"
    );
    let status_after = ok(ord_command(&ord, &["status"]));
    let status_stdout = String::from_utf8_lossy(&status_after.stdout);
    assert!(
        status_stdout.contains("f1.txt"),
        "expected conflict on f1.txt in status: {status_stdout}"
    );
}

#[test]
fn git_pull_stack_prune_removes_merged_gone_branches_and_refuses_unmerged() {
    let (ord, _bare, peer) = setup_colocated_with_bare_remote("git-pull-stack-prune");

    // 1. Create and push `merged-feat` with upstream tracking.
    ok(ord_command(&ord, &["switch", "-c", "merged-feat"]));
    fs::write(ord.work().join("merged.txt"), b"merged work\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "merged work"]));
    ok(ord_command(
        &ord,
        &["git", "push", "-u", "origin", "merged-feat"],
    ));

    // 2. Create and push `unmerged-feat` with upstream tracking, then add an unmerged local commit.
    ok(ord_command(&ord, &["switch", "main"]));
    ok(ord_command(&ord, &["switch", "-c", "unmerged-feat"]));
    fs::write(ord.work().join("unmerged.txt"), b"unmerged v1\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "unmerged v1"]));
    ok(ord_command(
        &ord,
        &["git", "push", "-u", "origin", "unmerged-feat"],
    ));
    fs::write(ord.work().join("unmerged.txt"), b"unmerged local only\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "unmerged local only"]));

    // Switch back to main.
    ok(ord_command(&ord, &["switch", "main"]));

    // On peer: fetch, merge `origin/merged-feat` into `main`, push `main`, and delete BOTH
    // `merged-feat` and `unmerged-feat` on the bare remote so both become `[gone]`.
    git_in(&peer, &["fetch", "-q", "origin"]);
    git_in(&peer, &["merge", "-q", "--no-edit", "origin/merged-feat"]);
    git_in(&peer, &["push", "-q", "origin", "main"]);
    git_in(
        &peer,
        &[
            "push",
            "-q",
            "origin",
            "--delete",
            "merged-feat",
            "unmerged-feat",
        ],
    );

    // Run `ord git pull --stack --prune`.
    let prune_out = ok(ord_command(&ord, &["git", "pull", "--stack", "--prune"]));
    let prune_stdout = String::from_utf8_lossy(&prune_out.stdout);
    let prune_stderr = String::from_utf8_lossy(&prune_out.stderr);
    assert!(
        prune_stdout.contains("Pruned merged branches: merged-feat"),
        "expected merged-feat to be pruned:\nstdout: {prune_stdout}\nstderr: {prune_stderr}"
    );
    assert!(
        prune_stderr.contains("refusing to prune branch 'unmerged-feat'"),
        "expected warning refusing to prune unmerged-feat:\nstderr: {prune_stderr}"
    );

    let list_after = ok(ord_command(&ord, &["branch", "list"]));
    let list_stdout = String::from_utf8_lossy(&list_after.stdout);
    assert!(
        !list_stdout.contains(" merged-feat "),
        "merged-feat should be removed from branch list:\n{list_stdout}"
    );
    assert!(
        list_stdout.contains(" unmerged-feat "),
        "unmerged-feat must be preserved:\n{list_stdout}"
    );

    // Undo restores the pruned branch cleanly.
    ok(ord_command(&ord, &["undo"]));
    let list_undone = ok(ord_command(&ord, &["branch", "list"]));
    assert!(
        String::from_utf8_lossy(&list_undone.stdout).contains(" merged-feat "),
        "undo must restore pruned branch"
    );
}

#[test]
fn branch_list_verbose_and_json_report_upstream_tracking_and_preserve_fast_path() {
    let (ord, _bare, peer) = setup_colocated_with_bare_remote("branch-list-upstream");

    // Create a local-only branch (no upstream tracking).
    ok(ord_command(&ord, &["branch", "create", "local-only"]));

    // Create a tracked branch whose remote branch will be deleted -> [gone].
    ok(ord_command(&ord, &["switch", "-c", "gone-feat"]));
    fs::write(ord.work().join("gone.txt"), b"gone\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "gone feat"]));
    ok(ord_command(
        &ord,
        &["git", "push", "-u", "origin", "gone-feat"],
    ));
    git_in(&peer, &["push", "-q", "origin", "--delete", "gone-feat"]);

    // Switch back to main, make 1 local commit and 1 remote commit -> ahead 1, behind 1.
    ok(ord_command(&ord, &["switch", "main"]));
    fs::write(ord.work().join("local-main.txt"), b"local\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "local main commit"]));

    fs::write(peer.join("peer-main.txt"), b"peer\n").unwrap();
    git_in(&peer, &["add", "peer-main.txt"]);
    git_in(&peer, &["commit", "-q", "-m", "peer main commit"]);
    git_in(&peer, &["push", "-q", "origin", "main"]);

    ok(ord_command(&ord, &["git", "fetch", "--prune"]));

    // `ord branch list -v` displays upstream ref, ahead/behind counts, and `[gone]`.
    let verbose = ok(ord_command(&ord, &["branch", "list", "-v"]));
    let verbose_stdout = String::from_utf8_lossy(&verbose.stdout);
    assert!(
        verbose_stdout.contains("[origin/main: ahead 1, behind 1]"),
        "expected ahead/behind on main:\n{verbose_stdout}"
    );
    assert!(
        verbose_stdout.contains("[origin/gone-feat] [gone]"),
        "expected [gone] on gone-feat:\n{verbose_stdout}"
    );
    assert!(
        verbose_stdout.contains("local-only"),
        "expected local-only in output:\n{verbose_stdout}"
    );

    // `ord branch list --json` includes optional upstream tracking objects.
    let json_out = ok(ord_command(&ord, &["branch", "list", "--json"]));
    let json_stdout = String::from_utf8_lossy(&json_out.stdout);
    assert!(
        json_stdout.contains(
            "\"upstream\":{\"name\":\"origin/main\",\"ahead\":1,\"behind\":1,\"gone\":false}"
        ),
        "expected main upstream JSON:\n{json_stdout}"
    );
    assert!(
        json_stdout.contains(
            "\"upstream\":{\"name\":\"origin/gone-feat\",\"ahead\":0,\"behind\":0,\"gone\":true}"
        ),
        "expected gone-feat upstream JSON:\n{json_stdout}"
    );

    // Zero-child-process fast path: when `.git/config` has no `[branch ...]` upstream sections,
    // `ord branch list -v` and `--json` succeed even when `ORD_GIT` points to a missing binary.
    let no_upstream = pqvcs_cli_test_support::git::colocated_repo("branch-list-fast-path");
    let mut cmd_v = ord_command(&no_upstream, &["branch", "list", "-v"]);
    cmd_v.env("ORD_GIT", no_upstream.dir().join("missing-git"));
    ok(cmd_v);

    let mut cmd_json = ord_command(&no_upstream, &["branch", "list", "--json"]);
    cmd_json.env("ORD_GIT", no_upstream.dir().join("missing-git"));
    let json_fast = ok(cmd_json);
    assert!(
        !String::from_utf8_lossy(&json_fast.stdout).contains("\"upstream\":"),
        "untracked branches should omit upstream field"
    );
}
