//! End-to-end integration tests for `ord pr sync` exporting stale Ordinality
//! revisions and force-with-lease pushing locally diverged stack branches when
//! no PRs were merged and trunk is unchanged.

#[cfg(unix)]
mod unix_pr_sync_diverged_tests {
    use std::ffi::OsStr;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use pqvcs_cli_test_support::git::{
        colocated_with_bare_origin, git_ok, git_text, ok_ord_in_process,
        run_ord_in_process_with_env,
    };
    use pqvcs_cli_test_support::{stderr, stdout, OrdHarness, TestDir};

    fn run_ord_with_env(
        ord: &OrdHarness,
        args: &[&str],
        extra_env: &[(&str, Option<&OsStr>)],
    ) -> std::process::Output {
        let mut env = vec![("NO_COLOR", None), ("CLICOLOR_FORCE", None)];
        env.extend_from_slice(extra_env);
        run_ord_in_process_with_env(ord, &ord.work(), args, &env)
    }

    fn write_executable(dir: &TestDir, name: &str, script: &str) -> PathBuf {
        let path = dir.path().join(name);
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn bare_git_text(bare: &Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .arg("--git-dir")
            .arg(bare)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    #[test]
    fn cli_pr_sync_exports_stale_mid_stack_amend_and_pushes_diverged_branches() {
        let (ord, bare) = colocated_with_bare_origin("pr-sync-diverged");

        // Build a 2-branch stack `main -> feat/base -> feat/top` and push both.
        ok_ord_in_process(&ord, &["switch", "-c", "feat/base"]);
        fs::write(ord.work().join("base.txt"), "base v1\n").unwrap();
        ok_ord_in_process(&ord, &["save", "-m", "Add base"]);

        ok_ord_in_process(&ord, &["switch", "-c", "feat/top"]);
        fs::write(ord.work().join("top.txt"), "top v1\n").unwrap();
        ok_ord_in_process(&ord, &["save", "-m", "Add top"]);

        git_ok(&ord, &["push", "-q", "origin", "feat/base", "feat/top"]);

        let old_base_sha = bare_git_text(&bare, &["rev-parse", "refs/heads/feat/base"])
            .trim()
            .to_owned();
        let old_top_sha = bare_git_text(&bare, &["rev-parse", "refs/heads/feat/top"])
            .trim()
            .to_owned();

        // Amend mid-stack `feat/base` while Git is unavailable so Ordinality
        // replays `feat/top` onto amended `feat/base`, leaving colocated Git
        // refs stale at `old_base_sha` and `old_top_sha`.
        ok_ord_in_process(&ord, &["switch", "feat/base"]);
        fs::write(ord.work().join("base.txt"), "base v2\n").unwrap();
        let missing_git = ord.dir().join("missing-git");
        let amend_out = run_ord_with_env(
            &ord,
            &["save", "--amend", "-m", "Add base v2"],
            &[("ORD_GIT", Some(missing_git.as_os_str()))],
        );
        assert!(
            amend_out.status.success(),
            "stdout={} stderr={}",
            stdout(&amend_out),
            stderr(&amend_out)
        );
        assert_eq!(
            git_text(&ord, &["rev-parse", "feat/base"]).trim(),
            old_base_sha,
            "Git ref feat/base should remain stale before `ord pr sync`"
        );
        assert_eq!(
            git_text(&ord, &["rev-parse", "feat/top"]).trim(),
            old_top_sha,
            "Git ref feat/top should remain stale before `ord pr sync`"
        );

        let tools = TestDir::new_executable("pr-sync-diverged-tools");
        let gh = write_executable(
            &tools,
            "fake-gh.sh",
            r#"#!/bin/sh
set -eu
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  head_arg=""
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "--head" ]; then
      head_arg="$2"
      shift 2
      continue
    fi
    shift
  done
  if [ "$head_arg" = "feat/base" ]; then
    printf '10\tAdd base\tOPEN\talice\tmain\tfeat/base\taaaa\thttps://github.com/acme/widgets/pull/10\n'
  elif [ "$head_arg" = "feat/top" ]; then
    printf '11\tAdd top\tOPEN\talice\tfeat/base\tfeat/top\tbbbb\thttps://github.com/acme/widgets/pull/11\n'
  fi
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
        );

        // 1. `--no-push` exports stale revisions locally without pushing to remote.
        let no_push = run_ord_with_env(
            &ord,
            &[
                "pr",
                "sync",
                "--no-push",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
                "--json",
            ],
            &[("ORD_GH", Some(gh.as_os_str()))],
        );
        assert!(
            no_push.status.success(),
            "stdout={} stderr={}",
            stdout(&no_push),
            stderr(&no_push)
        );
        let no_push_json = stdout(&no_push);
        assert!(
            no_push_json.contains("\"pruned_branches\":[]"),
            "{no_push_json}"
        );
        assert!(
            no_push_json.contains("\"rebased_branches\":[]"),
            "{no_push_json}"
        );
        assert!(
            no_push_json.contains("\"pushed_branches\":[]"),
            "{no_push_json}"
        );
        let exported_base_sha = git_text(&ord, &["rev-parse", "feat/base"])
            .trim()
            .to_owned();
        let exported_top_sha = git_text(&ord, &["rev-parse", "feat/top"]).trim().to_owned();
        assert_ne!(
            exported_base_sha, old_base_sha,
            "expected stale feat/base revision to be exported locally"
        );
        assert_ne!(
            exported_top_sha, old_top_sha,
            "expected stale feat/top revision to be exported locally"
        );
        assert_eq!(
            bare_git_text(&bare, &["rev-parse", "refs/heads/feat/base"]).trim(),
            old_base_sha,
            "--no-push must not update remote feat/base"
        );
        assert_eq!(
            bare_git_text(&bare, &["rev-parse", "refs/heads/feat/top"]).trim(),
            old_top_sha,
            "--no-push must not update remote feat/top"
        );

        // 2. Live `ord pr sync --json` pushes both diverged branches with --force-with-lease.
        let live_json_out = run_ord_with_env(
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
            &[("ORD_GH", Some(gh.as_os_str()))],
        );
        assert!(
            live_json_out.status.success(),
            "stdout={} stderr={}",
            stdout(&live_json_out),
            stderr(&live_json_out)
        );
        let live_json = stdout(&live_json_out);
        assert!(live_json.contains("\"pruned_branches\":[]"), "{live_json}");
        assert!(live_json.contains("\"rebased_branches\":[]"), "{live_json}");
        assert!(
            live_json.contains("\"pushed_branches\":[\"feat/base\",\"feat/top\"]"),
            "{live_json}"
        );
        assert_eq!(
            bare_git_text(&bare, &["rev-parse", "refs/heads/feat/base"]).trim(),
            exported_base_sha
        );
        assert_eq!(
            bare_git_text(&bare, &["rev-parse", "refs/heads/feat/top"]).trim(),
            exported_top_sha
        );
        assert_eq!(
            bare_git_text(&bare, &["show", "refs/heads/feat/base:base.txt"]),
            "base v2\n"
        );
        assert_eq!(
            bare_git_text(&bare, &["show", "refs/heads/feat/top:base.txt"]),
            "base v2\n"
        );
        assert_eq!(
            bare_git_text(&bare, &["show", "refs/heads/feat/top:top.txt"]),
            "top v1\n"
        );

        // 3. Second sync is idempotent (JSON and human).
        let second_json = run_ord_with_env(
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
            &[("ORD_GH", Some(gh.as_os_str()))],
        );
        assert!(second_json.status.success(), "{second_json:?}");
        assert!(
            stdout(&second_json).contains("\"pushed_branches\":[]"),
            "{}",
            stdout(&second_json)
        );

        let second_human = run_ord_with_env(
            &ord,
            &["pr", "sync", "--forge", "github", "--repo", "acme/widgets"],
            &[("ORD_GH", Some(gh.as_os_str()))],
        );
        assert!(second_human.status.success(), "{second_human:?}");
        let second_human_text = stdout(&second_human);
        assert!(
            second_human_text.contains("Stack is already up to date."),
            "{second_human_text}"
        );
        assert!(
            !second_human_text.contains("pushed branch:"),
            "{second_human_text}"
        );

        // 4. Amend mid-stack again while Git is unavailable, then run human `ord pr sync`:
        //    must export, push both branches, list pushed branches, and omit the up-to-date line.
        fs::write(ord.work().join("base.txt"), "base v3\n").unwrap();
        let amend_v3 = run_ord_with_env(
            &ord,
            &["save", "--amend", "-m", "Add base v3"],
            &[("ORD_GIT", Some(missing_git.as_os_str()))],
        );
        assert!(
            amend_v3.status.success(),
            "stdout={} stderr={}",
            stdout(&amend_v3),
            stderr(&amend_v3)
        );

        let live_human = run_ord_with_env(
            &ord,
            &["pr", "sync", "--forge", "github", "--repo", "acme/widgets"],
            &[("ORD_GH", Some(gh.as_os_str()))],
        );
        assert!(
            live_human.status.success(),
            "stdout={} stderr={}",
            stdout(&live_human),
            stderr(&live_human)
        );
        let live_human_text = stdout(&live_human);
        assert!(
            !live_human_text.contains("Stack is already up to date."),
            "human output must not claim up-to-date when branches were pushed: {live_human_text}"
        );
        assert!(
            live_human_text.contains("pushed branch:")
                && live_human_text.contains("feat/base")
                && live_human_text.contains("feat/top"),
            "{live_human_text}"
        );
        assert_eq!(
            bare_git_text(&bare, &["show", "refs/heads/feat/base:base.txt"]),
            "base v3\n"
        );
        assert_eq!(
            bare_git_text(&bare, &["show", "refs/heads/feat/top:base.txt"]),
            "base v3\n"
        );
    }
}
