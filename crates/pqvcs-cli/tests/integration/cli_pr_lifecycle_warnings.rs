//! End-to-end integration tests for colocated sync, trunk fast-forward, and
//! status branch-detection warnings in `ord pr checkout`, `ord pr sync`, and
//! `ord pr status`.

#[cfg(unix)]
mod unix_pr_lifecycle_warning_tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use pqvcs_cli_test_support::git::{git_ok, init_git, ok_ord_in_process, ord_command};
    use pqvcs_cli_test_support::{shared_keys, stderr, stdout, OrdHarness, TestDir};

    fn make_colocated_with_remote(name: &str, remote_url: &str) -> OrdHarness {
        let ord = OrdHarness::sharing_keys(name, shared_keys());
        init_git(&ord, "false");
        ok_ord_in_process(&ord, &["init"]);
        fs::write(ord.work().join("README.md"), "hello\n").unwrap();
        ok_ord_in_process(&ord, &["save", "-m", "initial"]);
        git_ok(&ord, &["remote", "add", "origin", remote_url]);
        ord
    }

    fn write_executable(dir: &TestDir, name: &str, script: &str) -> PathBuf {
        let path = dir.path().join(name);
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn init_bare_remote(dir: &TestDir, name: &str) -> PathBuf {
        let bare = dir.path().join(name);
        fs::create_dir_all(&bare).unwrap();
        let status = std::process::Command::new("git")
            .args(["init", "--bare", "--initial-branch=main"])
            .current_dir(&bare)
            .status()
            .unwrap();
        assert!(status.success(), "git init --bare failed");
        bare
    }

    #[test]
    fn cli_pr_checkout_surfaces_colocated_sync_warnings_and_skips_no_repo() {
        let ord = make_colocated_with_remote("pr-checkout-warn", "git@github.com:acme/widgets.git");
        let tools = TestDir::new_executable("pr-checkout-warn-tools");
        let gh = write_executable(
            &tools,
            "fake-gh.sh",
            r#"#!/bin/sh
set -eu
if [ "$1" = "pr" ] && [ "$2" = "checkout" ]; then
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
        );

        // 1. Healthy colocated checkout reports colocated_synced: true and empty warnings.
        let healthy = ord_command(&ord, &["pr", "checkout", "42", "--json"])
            .env("ORD_GH", &gh)
            .output()
            .unwrap();
        assert!(
            healthy.status.success(),
            "stdout={} stderr={}",
            stdout(&healthy),
            stderr(&healthy)
        );
        let healthy_json = stdout(&healthy);
        assert!(
            healthy_json.contains("\"colocated_synced\":true"),
            "{healthy_json}"
        );
        assert!(healthy_json.contains("\"warnings\":[]"), "{healthy_json}");
        assert!(stderr(&healthy).is_empty(), "stderr={}", stderr(&healthy));

        // 2. Colocated sync failure (Git moved ahead during checkout, then
        //    post-checkout import fails because Git is unavailable) warns in
        //    human mode, is suppressed by --quiet, and populates JSON fields.
        fs::write(ord.work().join("pr42.txt"), "from pr 42\n").unwrap();
        git_ok(&ord, &["add", "pr42.txt"]);
        git_ok(&ord, &["commit", "-m", "PR 42 commit"]);
        let missing_git = ord.dir().join("missing-git");
        let human_warn = ord_command(
            &ord,
            &[
                "pr",
                "checkout",
                "42",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
        )
        .env("ORD_GH", &gh)
        .env("ORD_GIT", &missing_git)
        .output()
        .unwrap();
        assert!(human_warn.status.success(), "{human_warn:?}");
        assert!(
            stdout(&human_warn).contains("Checked out PR #42 in acme/widgets."),
            "{}",
            stdout(&human_warn)
        );
        let human_err = stderr(&human_warn);
        assert!(human_err.contains("warning:"), "{human_err}");
        assert!(human_err.contains("ord git sync"), "{human_err}");

        let quiet_warn = ord_command(
            &ord,
            &[
                "--quiet",
                "pr",
                "checkout",
                "42",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
        )
        .env("ORD_GH", &gh)
        .env("ORD_GIT", &missing_git)
        .output()
        .unwrap();
        assert!(quiet_warn.status.success(), "{quiet_warn:?}");
        assert!(
            stderr(&quiet_warn).is_empty(),
            "quiet mode should suppress stderr warning: {}",
            stderr(&quiet_warn)
        );

        let json_warn = ord_command(
            &ord,
            &[
                "pr",
                "checkout",
                "42",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
                "--json",
            ],
        )
        .env("ORD_GH", &gh)
        .env("ORD_GIT", &missing_git)
        .output()
        .unwrap();
        assert!(json_warn.status.success(), "{json_warn:?}");
        let json_out = stdout(&json_warn);
        assert!(
            json_out.contains("\"colocated_synced\":false"),
            "{json_out}"
        );
        assert!(
            json_out.contains("colocated Ordinality sync failed after checkout"),
            "{json_out}"
        );
        assert!(json_out.contains("ord git sync"), "{json_out}");
        assert!(
            stderr(&json_warn).is_empty(),
            "JSON mode should not leak stderr warnings: {}",
            stderr(&json_warn)
        );

        // 3. Outside an Ordinality repository with explicit --forge/--repo must not warn.
        let outside = OrdHarness::sharing_keys("pr-checkout-no-repo", shared_keys());
        let outside_human = ord_command(
            &outside,
            &[
                "pr",
                "checkout",
                "42",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
        )
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
        assert!(outside_human.status.success(), "{outside_human:?}");
        assert!(
            stderr(&outside_human).is_empty(),
            "NoRepository should not warn: {}",
            stderr(&outside_human)
        );

        let outside_json = ord_command(
            &outside,
            &[
                "pr",
                "checkout",
                "42",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
                "--json",
            ],
        )
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
        assert!(outside_json.status.success(), "{outside_json:?}");
        let outside_out = stdout(&outside_json);
        assert!(
            outside_out.contains("\"colocated_synced\":false"),
            "{outside_out}"
        );
        assert!(outside_out.contains("\"warnings\":[]"), "{outside_out}");
    }

    #[test]
    fn cli_pr_sync_surfaces_trunk_fast_forward_skip_warnings() {
        let remote_dir = TestDir::new("pr-sync-warn-remote");
        let bare = init_bare_remote(&remote_dir, "origin.git");
        let ord = make_colocated_with_remote("pr-sync-warn", bare.to_str().unwrap());

        git_ok(&ord, &["push", "-u", "origin", "main"]);

        // Advance `main` on the bare remote via a temporary clone.
        let upstream_dir = TestDir::new("pr-sync-warn-upstream");
        let clone_path = upstream_dir.path().join("clone");
        assert!(std::process::Command::new("git")
            .args([
                "clone",
                bare.to_str().unwrap(),
                clone_path.to_str().unwrap(),
            ])
            .status()
            .unwrap()
            .success());
        fs::write(clone_path.join("upstream.txt"), "remote advance\n").unwrap();
        for args in [
            vec!["config", "user.name", "Upstream"],
            vec!["config", "user.email", "upstream@example.com"],
            vec!["checkout", "main"],
            vec!["add", "upstream.txt"],
            vec!["commit", "-m", "Upstream commit"],
            vec!["push", "origin", "main"],
        ] {
            assert!(
                std::process::Command::new("git")
                    .args(&args)
                    .current_dir(&clone_path)
                    .status()
                    .unwrap()
                    .success(),
                "git {args:?} failed"
            );
        }

        let tools = TestDir::new_executable("pr-sync-warn-tools");
        let gh = write_executable(
            &tools,
            "fake-gh.sh",
            r#"#!/bin/sh
set -eu
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
        );

        // 1. Local trunk `main` is currently checked out and behind `origin/main`.
        let human_checked_out = ord_command(
            &ord,
            &["pr", "sync", "--forge", "github", "--repo", "acme/widgets"],
        )
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
        assert!(human_checked_out.status.success(), "{human_checked_out:?}");
        let err = stderr(&human_checked_out);
        assert!(err.contains("warning:"), "{err}");
        assert!(err.contains("currently checked out"), "{err}");

        let quiet_checked_out = ord_command(
            &ord,
            &[
                "--quiet",
                "pr",
                "sync",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
        )
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
        assert!(quiet_checked_out.status.success(), "{quiet_checked_out:?}");
        assert!(
            stderr(&quiet_checked_out).is_empty(),
            "quiet mode should suppress stderr warning: {}",
            stderr(&quiet_checked_out)
        );

        let json_checked_out = ord_command(
            &ord,
            &[
                "pr",
                "sync",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
                "--json",
            ],
        )
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
        assert!(json_checked_out.status.success(), "{json_checked_out:?}");
        let json_out = stdout(&json_checked_out);
        assert!(
            json_out.contains("currently checked out"),
            "expected warning in JSON: {json_out}"
        );

        // 2. Diverge local `main` from `origin/main`, then switch to a feature branch.
        fs::write(ord.work().join("local_only.txt"), "diverge\n").unwrap();
        ok_ord_in_process(&ord, &["save", "-m", "Local main commit"]);
        ok_ord_in_process(&ord, &["switch", "-c", "feat/other"]);

        let human_diverged = ord_command(
            &ord,
            &[
                "pr",
                "sync",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
                "--no-push",
            ],
        )
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
        assert!(human_diverged.status.success(), "{human_diverged:?}");
        let div_err = stderr(&human_diverged);
        assert!(div_err.contains("warning:"), "{div_err}");
        assert!(div_err.contains("has diverged from"), "{div_err}");

        let json_diverged = ord_command(
            &ord,
            &[
                "pr",
                "sync",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
                "--no-push",
                "--json",
            ],
        )
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
        assert!(json_diverged.status.success(), "{json_diverged:?}");
        let div_json = stdout(&json_diverged);
        assert!(
            div_json.contains("has diverged from"),
            "expected diverged warning in JSON: {div_json}"
        );
    }

    #[test]
    fn cli_pr_status_surfaces_repo_and_git_errors_and_skips_no_repo() {
        let ord = make_colocated_with_remote("pr-status-warn", "git@github.com:acme/widgets.git");
        let tools = TestDir::new_executable("pr-status-warn-tools");
        let gh = write_executable(
            &tools,
            "fake-gh.sh",
            r#"#!/bin/sh
set -eu
if [ "$1" = "pr" ] && [ "$2" = "status" ]; then
  printf '{"currentBranch":null,"createdBy":[],"needsReview":[]}\n'
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
        );

        // 1. Unavailable Git in a colocated repo warns in human mode and JSON mode.
        let missing_git = ord.dir().join("missing-git");
        let git_human = ord_command(
            &ord,
            &[
                "pr",
                "status",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
        )
        .env("ORD_GH", &gh)
        .env("ORD_GIT", &missing_git)
        .output()
        .unwrap();
        assert!(git_human.status.success(), "{git_human:?}");
        let git_err = stderr(&git_human);
        assert!(git_err.contains("warning:"), "{git_err}");
        assert!(git_err.contains("Git is unavailable"), "{git_err}");

        let git_json = ord_command(
            &ord,
            &[
                "pr",
                "status",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
                "--json",
            ],
        )
        .env("ORD_GH", &gh)
        .env("ORD_GIT", &missing_git)
        .output()
        .unwrap();
        assert!(git_json.status.success(), "{git_json:?}");
        let git_json_out = stdout(&git_json);
        assert!(git_json_out.contains("\"branch\":null"), "{git_json_out}");
        assert!(
            git_json_out.contains("Git is unavailable"),
            "{git_json_out}"
        );

        // 2. Corrupt `.ord/config` causes `open_repo` to fail with a non-NoRepository error.
        fs::write(ord.work().join(".ord/config"), "not_a_valid_key = broken\n").unwrap();
        let repo_human = ord_command(
            &ord,
            &[
                "pr",
                "status",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
        )
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
        assert!(repo_human.status.success(), "{repo_human:?}");
        let repo_err = stderr(&repo_human);
        assert!(repo_err.contains("warning:"), "{repo_err}");
        assert!(
            repo_err.contains("could not detect current branch from local Ordinality repository"),
            "{repo_err}"
        );

        let repo_quiet = ord_command(
            &ord,
            &[
                "--quiet",
                "pr",
                "status",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
        )
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
        assert!(repo_quiet.status.success(), "{repo_quiet:?}");
        assert!(
            stderr(&repo_quiet).is_empty(),
            "quiet mode should suppress stderr warning: {}",
            stderr(&repo_quiet)
        );

        let repo_json = ord_command(
            &ord,
            &[
                "pr",
                "status",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
                "--json",
            ],
        )
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
        assert!(repo_json.status.success(), "{repo_json:?}");
        let repo_json_out = stdout(&repo_json);
        assert!(
            repo_json_out
                .contains("could not detect current branch from local Ordinality repository"),
            "{repo_json_out}"
        );

        // 3. Outside an Ordinality repository with explicit --forge/--repo must not warn.
        let outside = OrdHarness::sharing_keys("pr-status-no-repo", shared_keys());
        let outside_human = ord_command(
            &outside,
            &[
                "pr",
                "status",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
        )
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
        assert!(outside_human.status.success(), "{outside_human:?}");
        assert!(
            stderr(&outside_human).is_empty(),
            "NoRepository should not warn: {}",
            stderr(&outside_human)
        );

        let outside_json = ord_command(
            &outside,
            &[
                "pr",
                "status",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
                "--json",
            ],
        )
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
        assert!(outside_json.status.success(), "{outside_json:?}");
        let outside_out = stdout(&outside_json);
        assert!(outside_out.contains("\"branch\":null"), "{outside_out}");
        assert!(outside_out.contains("\"warnings\":[]"), "{outside_out}");
    }
}
