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
