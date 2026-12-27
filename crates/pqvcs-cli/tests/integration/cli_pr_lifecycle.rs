//! End-to-end integration tests for `ord pr` pre-push export, head-filtered
//! stack updates, `ord pr sync`, daily lifecycle subcommands, and inline reviews.

#[cfg(unix)]
mod unix_pr_lifecycle_tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use pqvcs_cli_test_support::git::{git_ok, ord_command};
    use pqvcs_cli_test_support::git::{git_text, init_git, ok_ord_in_process};
    use pqvcs_cli_test_support::{shared_keys, stdout, OrdHarness, TestDir};

    fn make_colocated_with_remote(name: &str, remote_url: &str) -> OrdHarness {
        let ord = OrdHarness::sharing_keys(name, shared_keys());
        init_git(&ord, "false");
        ok_ord_in_process(&ord, &["init"]);
        fs::write(ord.work().join("README.md"), "hello\n").unwrap();
        ok_ord_in_process(&ord, &["save", "-m", "initial"]);
        git_ok(&ord, &["remote", "add", "origin", remote_url]);
        ord
    }

    fn run_ord(ord: &OrdHarness, args: &[&str]) -> std::process::Output {
        ord_command(ord, args).output().unwrap()
    }

    fn write_executable(dir: &TestDir, name: &str, script: &str) -> PathBuf {
        let path = dir.path().join(name);
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn read_log(path: &Path) -> String {
        fs::read_to_string(path).unwrap_or_default()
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
    fn cli_pr_create_push_exports_stale_ordinality_commits_before_pushing() {
        let remote_dir = TestDir::new("pr-push-export-remote");
        let bare = init_bare_remote(&remote_dir, "origin.git");
        let ord = make_colocated_with_remote("pr-push-export", bare.to_str().unwrap());

        // Push initial main to bare remote.
        git_ok(&ord, &["push", "-u", "origin", "main"]);

        // Create a feature branch, then record an Ordinality commit while Git is
        // unavailable so `refs/heads/feat/stale-export` remains stale at `main`.
        assert!(run_ord(&ord, &["switch", "-c", "feat/stale-export"])
            .status
            .success());
        let main_sha = git_text(&ord, &["rev-parse", "main"]).trim().to_owned();
        fs::write(ord.work().join("export_me.txt"), "fresh commit\n").unwrap();
        let save_out = ord_command(&ord, &["save", "-m", "Add unexported work"])
            .env("ORD_GIT", ord.dir().join("missing-git"))
            .output()
            .unwrap();
        assert!(save_out.status.success(), "{save_out:?}");
        assert_eq!(
            git_text(&ord, &["rev-parse", "feat/stale-export"]).trim(),
            main_sha,
            "Git ref should still be stale before `ord pr create --push`"
        );

        let tools = TestDir::new_executable("pr-push-export-tools");
        let log_file = tools.path().join("gh.log");
        let gh = write_executable(
            &tools,
            "fake-gh.sh",
            &format!(
                r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "{log}"
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "create" ]; then
  printf 'https://github.com/acme/widgets/pull/77\n'
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
                log = log_file.display()
            ),
        );

        let out = ord_command(
            &ord,
            &[
                "pr",
                "create",
                "--push",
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
        assert!(
            out.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );

        // The stale local Git branch must have been re-exported before pushing,
        // and the bare remote must now contain `export_me.txt`.
        let remote_sha = std::process::Command::new("git")
            .args([
                "--git-dir",
                bare.to_str().unwrap(),
                "rev-parse",
                "refs/heads/feat/stale-export",
            ])
            .output()
            .unwrap();
        assert!(remote_sha.status.success(), "{remote_sha:?}");
        let remote_head = String::from_utf8_lossy(&remote_sha.stdout)
            .trim()
            .to_owned();
        assert_ne!(
            remote_head, main_sha,
            "expected exported Ordinality commit to be pushed, not stale main"
        );
        let remote_file = std::process::Command::new("git")
            .args([
                "--git-dir",
                bare.to_str().unwrap(),
                "show",
                "refs/heads/feat/stale-export:export_me.txt",
            ])
            .output()
            .unwrap();
        assert!(remote_file.status.success(), "{remote_file:?}");
        assert_eq!(
            String::from_utf8_lossy(&remote_file.stdout),
            "fresh commit\n"
        );
    }

    #[test]
    fn cli_pr_create_stack_uses_head_filter_and_refreshes_stack_links_and_proof() {
        let ord = make_colocated_with_remote("pr-stack-refresh", "git@github.com:acme/widgets.git");

        assert!(run_ord(&ord, &["switch", "-c", "feat/base"])
            .status
            .success());
        fs::write(ord.work().join("base.txt"), "layer 1\n").unwrap();
        assert!(
            run_ord(&ord, &["save", "-m", "Add base layer\n\nBase body"])
                .status
                .success()
        );

        assert!(run_ord(&ord, &["switch", "-c", "feat/top"])
            .status
            .success());
        fs::write(ord.work().join("top.txt"), "layer 2\n").unwrap();
        // Create an offline `.ocp` proof bundle for `--attach-proof`.
        let proof_out = run_ord(&ord, &["proof", "create"]);
        assert!(proof_out.status.success(), "{proof_out:?}");
        let _ = run_ord(&ord, &["save", "-m", "Add top layer\n\nTop body"]);

        let tools = TestDir::new_executable("pr-stack-refresh-tools");
        let log_file = tools.path().join("gh.log");
        let body_dir = tools.path().join("bodies");
        fs::create_dir_all(&body_dir).unwrap();
        let gh = write_executable(
            &tools,
            "fake-gh.sh",
            &format!(
                r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "{log}"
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
    printf '10\tAdd base layer\tOPEN\talice\tmain\tfeat/base\taaaa\thttps://github.com/acme/widgets/pull/10\tBase body\n'
  elif [ "$head_arg" = "feat/top" ]; then
    printf '11\tAdd top layer\tOPEN\talice\tfeat/base\tfeat/top\tbbbb\thttps://github.com/acme/widgets/pull/11\tTop body\n'
  elif [ -z "$head_arg" ]; then
    printf '10\tAdd base layer\tOPEN\talice\tmain\tfeat/base\taaaa\thttps://github.com/acme/widgets/pull/10\tBase body\n'
    printf '11\tAdd top layer\tOPEN\talice\tfeat/base\tfeat/top\tbbbb\thttps://github.com/acme/widgets/pull/11\tTop body\n'
  fi
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "edit" ]; then
  pr_num="$3"
  shift 3
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "--body" ]; then
      printf '%s' "$2" > "{bodies}/pr_${{pr_num}}.txt"
      shift 2
      continue
    fi
    shift
  done
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
                log = log_file.display(),
                bodies = body_dir.display()
            ),
        );

        let out = ord_command(
            &ord,
            &["pr", "create", "--stack", "--attach-proof", "--json"],
        )
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
        assert!(
            out.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let json_text = stdout(&out);
        assert!(json_text.contains("\"action\":\"updated\""), "{json_text}");

        // Verify a single batched `pr list --state open --limit 100` lookup was used
        // instead of per-branch `--head` queries when fewer than 100 PRs are open.
        let log = read_log(&log_file);
        assert!(log.contains("--limit 100"), "{log}");
        assert!(!log.contains("--head feat/base"), "{log}");
        assert!(!log.contains("--head feat/top"), "{log}");
        assert_eq!(
            log.lines().filter(|l| l.starts_with("pr list")).count(),
            1,
            "{log}"
        );

        // Verify both PR bodies received the deterministic stack navigation block
        // and the `.ocp` proof summary markers.
        let body10 = fs::read_to_string(body_dir.join("pr_10.txt")).unwrap();
        let body11 = fs::read_to_string(body_dir.join("pr_11.txt")).unwrap();
        for (label, body) in [("pr_10", &body10), ("pr_11", &body11)] {
            assert!(
                body.contains("<!-- ord-stack:begin -->"),
                "{label} missing stack begin: {body}"
            );
            assert!(
                body.contains("<!-- ord-stack:end -->"),
                "{label} missing stack end: {body}"
            );
            assert!(
                body.contains("#10") && body.contains("#11"),
                "{label} missing stack links: {body}"
            );
            assert!(
                body.contains("<!-- ord-proof:begin -->"),
                "{label} missing proof begin: {body}"
            );
            assert!(
                body.contains("Proof Digest: sha384:"),
                "{label} missing proof digest: {body}"
            );
        }
    }

    #[test]
    fn cli_pr_sync_prunes_merged_rebases_pushes_and_retargets_on_github_and_gitlab() {
        for (forge, env_key, repo_spec) in [
            ("github", "ORD_GH", "acme/widgets"),
            ("gitlab", "ORD_GLAB", "org/widgets"),
        ] {
            let remote_dir = TestDir::new(&format!("pr-sync-{forge}-remote"));
            let bare = init_bare_remote(&remote_dir, "origin.git");
            let ord =
                make_colocated_with_remote(&format!("pr-sync-{forge}"), bare.to_str().unwrap());

            // Push main to bare remote.
            git_ok(&ord, &["push", "-u", "origin", "main"]);

            // Build stack: main -> feat/base -> feat/top.
            assert!(run_ord(&ord, &["switch", "-c", "feat/base"])
                .status
                .success());
            fs::write(ord.work().join("base.txt"), "base change\n").unwrap();
            assert!(run_ord(&ord, &["save", "-m", "Add base"]).status.success());

            assert!(run_ord(&ord, &["switch", "-c", "feat/top"])
                .status
                .success());
            fs::write(ord.work().join("top.txt"), "top change\n").unwrap();
            assert!(run_ord(&ord, &["save", "-m", "Add top"]).status.success());

            git_ok(&ord, &["push", "origin", "feat/base", "feat/top"]);

            // Simulate PR #10 (`feat/base`) merged into `main` on the bare remote via a temp clone.
            let merge_dir = TestDir::new(&format!("pr-sync-{forge}-merge"));
            let clone_path = merge_dir.path().join("clone");
            let clone_status = std::process::Command::new("git")
                .args([
                    "clone",
                    bare.to_str().unwrap(),
                    clone_path.to_str().unwrap(),
                ])
                .status()
                .unwrap();
            assert!(clone_status.success());
            for args in [
                vec!["config", "user.name", "Merger"],
                vec!["config", "user.email", "merger@example.com"],
                vec!["checkout", "main"],
                vec!["merge", "--no-ff", "origin/feat/base", "-m", "Merge PR #10"],
            ] {
                let s = std::process::Command::new("git")
                    .args(&args)
                    .current_dir(&clone_path)
                    .status()
                    .unwrap();
                assert!(s.success(), "git {args:?} failed");
            }
            fs::write(clone_path.join("upstream.txt"), "from upstream\n").unwrap();
            for args in [
                vec!["add", "upstream.txt"],
                vec!["commit", "-m", "Upstream main advance"],
                vec!["push", "origin", "main"],
            ] {
                let s = std::process::Command::new("git")
                    .args(&args)
                    .current_dir(&clone_path)
                    .status()
                    .unwrap();
                assert!(s.success(), "git {args:?} failed");
            }

            let tools = TestDir::new_executable(&format!("pr-sync-{forge}-tools"));
            let log_file = tools.path().join("forge.log");
            let script = if forge == "github" {
                format!(
                    r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "{log}"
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
    printf '10\tAdd base\tMERGED\talice\tmain\tfeat/base\taaaa\thttps://github.com/acme/widgets/pull/10\t\n'
  elif [ "$head_arg" = "feat/top" ]; then
    printf '11\tAdd top\tOPEN\talice\tfeat/base\tfeat/top\tbbbb\thttps://github.com/acme/widgets/pull/11\t\n'
  fi
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "edit" ]; then
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
                    log = log_file.display()
                )
            } else {
                format!(
                    r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "{log}"
if [ "$1" = "mr" ] && [ "$2" = "list" ]; then
  src_arg=""
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "--source-branch" ]; then
      src_arg="$2"
      shift 2
      continue
    fi
    shift
  done
  if [ "$src_arg" = "feat/base" ]; then
    printf '[{{"iid":10,"title":"Add base","state":"merged","author":{{"username":"alice"}},"target_branch":"main","source_branch":"feat/base","sha":"aaaa","web_url":"https://gitlab.com/org/widgets/-/merge_requests/10","description":""}}]\n'
  elif [ "$src_arg" = "feat/top" ]; then
    printf '[{{"iid":11,"title":"Add top","state":"opened","author":{{"username":"alice"}},"target_branch":"feat/base","source_branch":"feat/top","sha":"bbbb","web_url":"https://gitlab.com/org/widgets/-/merge_requests/11","description":""}}]\n'
  fi
  exit 0
fi
if [ "$1" = "mr" ] && [ "$2" = "update" ]; then
  exit 0
fi
echo "unexpected glab args: $*" >&2
exit 1
"#,
                    log = log_file.display()
                )
            };
            let tool_bin = write_executable(&tools, "fake-forge.sh", &script);

            // 1. `--dry-run` must not call the forge CLI.
            let dry = ord_command(
                &ord,
                &[
                    "pr",
                    "sync",
                    "--forge",
                    forge,
                    "--repo",
                    repo_spec,
                    "--dry-run",
                    "--json",
                ],
            )
            .env(env_key, &tool_bin)
            .output()
            .unwrap();
            assert!(dry.status.success(), "{dry:?}");
            assert!(!log_file.exists(), "dry-run must not invoke {forge}");
            let dry_json = stdout(&dry);
            assert!(dry_json.contains("\"command\":\"pr sync\""), "{dry_json}");
            assert!(dry_json.contains("\"dry_run\":true"), "{dry_json}");

            // 2. Live `ord pr sync` prunes feat/base, rebases feat/top onto new main,
            // pushes feat/top, and retargets PR/MR #11 to `main`.
            let live = ord_command(
                &ord,
                &[
                    "pr", "sync", "--forge", forge, "--repo", repo_spec, "--json",
                ],
            )
            .env(env_key, &tool_bin)
            .output()
            .unwrap();
            assert!(
                live.status.success(),
                "forge={forge} stdout={} stderr={}",
                String::from_utf8_lossy(&live.stdout),
                String::from_utf8_lossy(&live.stderr)
            );
            let live_json = stdout(&live);
            assert!(
                live_json.contains("\"pruned_branches\":[\"feat/base\"]"),
                "{live_json}"
            );
            assert!(
                live_json.contains("\"rebased_branches\":[\"feat/top\"]"),
                "{live_json}"
            );
            assert!(
                live_json.contains("\"pushed_branches\":[\"feat/top\"]"),
                "{live_json}"
            );
            assert!(live_json.contains("\"base_ref\":\"main\""), "{live_json}");

            // Working copy on `feat/top` now has both `upstream.txt` and `top.txt`.
            assert!(ord.work().join("upstream.txt").exists());
            assert!(ord.work().join("top.txt").exists());

            // Verify forge retarget call.
            let log = read_log(&log_file);
            if forge == "github" {
                assert!(
                    log.contains("pr edit 11 --repo acme/widgets --base main"),
                    "{log}"
                );
            } else {
                assert!(
                    log.contains("mr update 11 --repo org/widgets --target-branch main"),
                    "{log}"
                );
            }
        }
    }

    #[test]
    fn cli_pr_daily_lifecycle_subcommands_github_and_gitlab_including_dry_run_and_validation() {
        // GitHub lifecycle subcommands.
        let gh_ord = make_colocated_with_remote("pr-life-gh", "git@github.com:acme/widgets.git");
        let tools = TestDir::new_executable("pr-life-tools");
        let gh_log = tools.path().join("gh.log");
        let gh = write_executable(
            &tools,
            "fake-gh.sh",
            &format!(
                r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "{log}"
if [ "$1" = "pr" ] && [ "$2" = "checks" ]; then
  printf 'ci/build\tpass\t12s\thttps://github.com/acme/widgets/runs/1\n'
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "diff" ]; then
  printf 'diff --git a/README.md b/README.md\n+hello\n'
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "status" ]; then
  printf '{{"currentBranch":{{"number":42,"title":"Current","state":"OPEN","baseRefName":"main","headRefName":"feat/a","url":"https://github.com/acme/widgets/pull/42"}},"createdBy":[],"needsReview":[]}}\n'
  exit 0
fi
if [ "$1" = "pr" ]; then
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
                log = gh_log.display()
            ),
        );

        // Dry-run mutating lifecycle commands must not invoke `gh`.
        for args in [
            vec!["pr", "checkout", "42", "--dry-run", "--json"],
            vec![
                "pr",
                "edit",
                "42",
                "--title",
                "New title",
                "--add-label",
                "bug",
                "--dry-run",
                "--json",
            ],
            vec![
                "pr",
                "close",
                "42",
                "--comment",
                "closing",
                "--delete-branch",
                "--dry-run",
                "--json",
            ],
            vec!["pr", "reopen", "42", "--dry-run", "--json"],
            vec!["pr", "ready", "42", "--undo", "--dry-run", "--json"],
        ] {
            let out = ord_command(&gh_ord, &args)
                .env("ORD_GH", &gh)
                .output()
                .unwrap();
            assert!(out.status.success(), "args={args:?} out={out:?}");
            assert!(stdout(&out).contains("\"dry_run\":true"));
        }
        assert!(!gh_log.exists(), "dry-run commands must not invoke gh");

        // Live GitHub lifecycle commands (JSON & human).
        let checks = ord_command(&gh_ord, &["pr", "checks", "42", "--json"])
            .env("ORD_GH", &gh)
            .output()
            .unwrap();
        assert!(checks.status.success(), "{checks:?}");
        assert!(stdout(&checks).contains("\"name\":\"ci/build\""));

        let diff = ord_command(&gh_ord, &["pr", "diff", "42"])
            .env("ORD_GH", &gh)
            .output()
            .unwrap();
        assert!(diff.status.success(), "{diff:?}");
        assert!(stdout(&diff).contains("diff --git a/README.md"));

        let status = ord_command(&gh_ord, &["pr", "status", "--json"])
            .env("ORD_GH", &gh)
            .output()
            .unwrap();
        assert!(status.status.success(), "{status:?}");
        assert!(stdout(&status).contains("\"command\":\"pr status\""));
        assert!(stdout(&status).contains("\"number\":42"));

        for args in [
            vec!["pr", "checkout", "42"],
            vec![
                "pr",
                "edit",
                "42",
                "--title",
                "Updated",
                "--body",
                "Body",
                "--base",
                "main",
                "--add-label",
                "ready",
                "--remove-label",
                "wip",
            ],
            vec!["pr", "close", "42", "--comment", "Done", "--delete-branch"],
            vec!["pr", "reopen", "42", "--comment", "Reopened"],
            vec!["pr", "ready", "42"],
        ] {
            let out = ord_command(&gh_ord, &args)
                .env("ORD_GH", &gh)
                .output()
                .unwrap();
            assert!(out.status.success(), "args={args:?} out={out:?}");
        }
        let log = read_log(&gh_log);
        assert!(log.contains("pr checkout 42 --repo acme/widgets"), "{log}");
        assert!(
            log.contains("pr edit 42 --repo acme/widgets --base main --title Updated --body Body --add-label ready --remove-label wip"),
            "{log}"
        );
        assert!(
            log.contains("pr close 42 --repo acme/widgets --comment Done --delete-branch"),
            "{log}"
        );
        assert!(
            log.contains("pr reopen 42 --repo acme/widgets --comment Reopened"),
            "{log}"
        );
        assert!(log.contains("pr ready 42 --repo acme/widgets"), "{log}");

        // Validation: reject flag-injection on labels and empty `edit`.
        let bad_label = ord_command(
            &gh_ord,
            &["pr", "edit", "42", "--add-label=--evil", "--json"],
        )
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
        assert!(!bad_label.status.success());

        let empty_edit = ord_command(&gh_ord, &["pr", "edit", "42", "--json"])
            .env("ORD_GH", &gh)
            .output()
            .unwrap();
        assert!(!empty_edit.status.success());

        // GitLab lifecycle subcommands.
        let gl_ord =
            make_colocated_with_remote("pr-life-gl", "https://gitlab.com/org/platform/widgets.git");
        let glab_log = tools.path().join("glab.log");
        let glab = write_executable(
            &tools,
            "fake-glab.sh",
            &format!(
                r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "{log}"
if [ "$1" = "mr" ] && [ "$2" = "view" ]; then
  printf '{{"iid":7,"head_pipeline":{{"id":99,"status":"success","web_url":"https://gitlab.com/org/platform/widgets/-/pipelines/99"}}}}\n'
  exit 0
fi
if [ "$1" = "mr" ] && [ "$2" = "diff" ]; then
  printf 'diff --git a/README.md b/README.md\n+gitlab\n'
  exit 0
fi
if [ "$1" = "mr" ] && [ "$2" = "list" ]; then
  printf '[{{"iid":7,"title":"GL MR","state":"opened","author":{{"username":"bob"}},"target_branch":"main","source_branch":"feat/gl","sha":"1122","web_url":"https://gitlab.com/org/platform/widgets/-/merge_requests/7"}}]\n'
  exit 0
fi
if [ "$1" = "mr" ]; then
  exit 0
fi
echo "unexpected glab args: $*" >&2
exit 1
"#,
                log = glab_log.display()
            ),
        );

        let gl_checks = ord_command(&gl_ord, &["pr", "checks", "7", "--json"])
            .env("ORD_GLAB", &glab)
            .output()
            .unwrap();
        assert!(gl_checks.status.success(), "{gl_checks:?}");
        assert!(stdout(&gl_checks).contains("\"name\":\"pipeline #99\""));

        let gl_status = ord_command(&gl_ord, &["pr", "status", "--json"])
            .env("ORD_GLAB", &glab)
            .output()
            .unwrap();
        assert!(gl_status.status.success(), "{gl_status:?}");
        assert!(stdout(&gl_status).contains("\"forge\":\"gitlab\""));

        for args in [
            vec!["pr", "checkout", "7"],
            vec![
                "pr",
                "edit",
                "7",
                "--title",
                "GL Updated",
                "--add-label",
                "bug",
            ],
            vec!["pr", "close", "7"],
            vec!["pr", "reopen", "7"],
            vec!["pr", "ready", "7", "--undo"],
        ] {
            let out = ord_command(&gl_ord, &args)
                .env("ORD_GLAB", &glab)
                .output()
                .unwrap();
            assert!(out.status.success(), "args={args:?} out={out:?}");
        }
        let glog = read_log(&glab_log);
        assert!(
            glog.contains("mr checkout 7 --repo org/platform/widgets"),
            "{glog}"
        );
        assert!(
            glog.contains("mr update 7 --repo org/platform/widgets --title GL Updated --label bug"),
            "{glog}"
        );
        assert!(
            glog.contains("mr close 7 --repo org/platform/widgets"),
            "{glog}"
        );
        assert!(
            glog.contains("mr reopen 7 --repo org/platform/widgets"),
            "{glog}"
        );
        assert!(
            glog.contains("mr update 7 --repo org/platform/widgets --draft"),
            "{glog}"
        );
    }

    #[test]
    fn cli_pr_inline_review_comments_github_and_gitlab_including_dry_run_and_validation() {
        let tools = TestDir::new_executable("pr-inline-tools");

        // GitHub inline review.
        let gh_ord = make_colocated_with_remote("pr-inline-gh", "git@github.com:acme/widgets.git");
        let gh_log = tools.path().join("gh.log");
        let gh = write_executable(
            &tools,
            "fake-gh.sh",
            &format!(
                r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "{log}"
exit 0
"#,
                log = gh_log.display()
            ),
        );

        let gh_dry = ord_command(
            &gh_ord,
            &[
                "pr",
                "review",
                "42",
                "--comment",
                "--path",
                "src/lib.rs",
                "--line",
                "12",
                "--body",
                "Consider helper",
                "--dry-run",
                "--json",
            ],
        )
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
        assert!(gh_dry.status.success(), "{gh_dry:?}");
        assert!(!gh_log.exists());
        let gh_dry_json = stdout(&gh_dry);
        assert!(
            gh_dry_json.contains("\"path\":\"src/lib.rs\""),
            "{gh_dry_json}"
        );
        assert!(gh_dry_json.contains("\"line\":12"), "{gh_dry_json}");

        let gh_live = ord_command(
            &gh_ord,
            &[
                "pr",
                "review",
                "42",
                "--comment",
                "--path",
                "src/lib.rs",
                "--line",
                "12",
                "--body",
                "Consider helper",
            ],
        )
        .env("ORD_GH", &gh)
        .output()
        .unwrap();
        assert!(gh_live.status.success(), "{gh_live:?}");
        let log = read_log(&gh_log);
        assert!(
            log.contains("api repos/acme/widgets/pulls/42/reviews --method POST"),
            "{log}"
        );
        assert!(log.contains("comments[][path]=src/lib.rs"), "{log}");
        assert!(log.contains("comments[][line]=12"), "{log}");

        // Validation: reject missing pair, line 0, traversal path, and flag-injection path.
        for bad_args in [
            vec!["pr", "review", "42", "--path", "src/lib.rs", "--body", "hi"],
            vec!["pr", "review", "42", "--line", "5", "--body", "hi"],
            vec![
                "pr",
                "review",
                "42",
                "--path",
                "src/lib.rs",
                "--line",
                "0",
                "--body",
                "hi",
            ],
            vec![
                "pr",
                "review",
                "42",
                "--path",
                "../secret.txt",
                "--line",
                "5",
                "--body",
                "hi",
            ],
            vec![
                "pr",
                "review",
                "42",
                "--path=--evil",
                "--line",
                "5",
                "--body",
                "hi",
            ],
        ] {
            let out = ord_command(&gh_ord, &bad_args)
                .env("ORD_GH", &gh)
                .output()
                .unwrap();
            assert!(!out.status.success(), "expected failure for {bad_args:?}");
        }

        // GitLab inline review.
        let gl_ord = make_colocated_with_remote(
            "pr-inline-gl",
            "https://gitlab.com/org/platform/widgets.git",
        );
        let glab_log = tools.path().join("glab.log");
        let glab = write_executable(
            &tools,
            "fake-glab.sh",
            &format!(
                r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> "{log}"
if [ "$1" = "mr" ] && [ "$2" = "view" ]; then
  printf '{{"iid":7,"diff_refs":{{"base_sha":"aaaa","head_sha":"bbbb","start_sha":"cccc"}}}}\n'
  exit 0
fi
if [ "$1" = "api" ]; then
  exit 0
fi
echo "unexpected glab args: $*" >&2
exit 1
"#,
                log = glab_log.display()
            ),
        );

        let gl_live = ord_command(
            &gl_ord,
            &[
                "pr",
                "review",
                "7",
                "--comment",
                "--path",
                "src/main.rs",
                "--line",
                "20",
                "--body",
                "Nit",
                "--json",
            ],
        )
        .env("ORD_GLAB", &glab)
        .output()
        .unwrap();
        assert!(gl_live.status.success(), "{gl_live:?}");
        let glog = read_log(&glab_log);
        assert!(
            glog.contains("api projects/org%2Fplatform%2Fwidgets/merge_requests/7/discussions"),
            "{glog}"
        );
        assert!(glog.contains("position[new_path]=src/main.rs"), "{glog}");
        assert!(glog.contains("position[new_line]=20"), "{glog}");
    }
}
