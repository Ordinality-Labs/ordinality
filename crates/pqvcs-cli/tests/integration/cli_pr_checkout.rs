//! Integration tests for `ord pr checkout` isolated workspace mode
//! (`--workspace`, `--isolated`), clean-working-copy guard (`--force`),
//! `--dry-run` output, and rollback on forge CLI failure.

#[cfg(unix)]
mod unix_pr_checkout_tests {
    use std::ffi::OsStr;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};

    use crate::in_process_runner::{ok_ord_in_process, run_ord_in_process_with_env};
    use pqvcs_cli_test_support::git::colocated_with_remote;
    use pqvcs_cli_test_support::{shared_keys, stderr, stdout, OrdHarness, TestDir};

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

    fn read_log(path: &Path) -> String {
        fs::read_to_string(path).unwrap_or_default()
    }

    #[test]
    fn cli_pr_checkout_workspace_and_isolated_preserve_active_tree() {
        let ord = colocated_with_remote("pr-co-iso", "git@github.com:acme/widgets.git");
        let tools = TestDir::new_executable("pr-co-iso-tools");
        let gh_log = tools.path().join("gh.log");
        let cwd_log = tools.path().join("cwd.log");

        // Fake `gh` records its working directory and arguments, and simulates
        // checking out a PR branch by creating a commit inside its current directory.
        let gh = write_executable(
            &tools,
            "fake-gh.sh",
            &format!(
                r#"#!/bin/sh
set -eu
pwd >> "{cwd_log}"
printf '%s\n' "$*" >> "{gh_log}"
if [ "$1" = "pr" ] && [ "$2" = "checkout" ]; then
  num="$3"
  git checkout --detach HEAD >/dev/null 2>&1
  printf 'from pr %s\n' "$num" > "pr-$num.txt"
  git add "pr-$num.txt"
  git commit -m "PR $num commit" >/dev/null 2>&1
  exit 0
fi
echo "unexpected gh args: $*" >&2
exit 1
"#,
                cwd_log = cwd_log.display(),
                gh_log = gh_log.display(),
            ),
        );

        // Leave an unsaved edit in the primary workspace to prove isolated
        // checkouts never touch or reject a dirty primary working copy.
        fs::write(ord.work().join("wip.txt"), "unsaved local work\n").unwrap();

        // 1. `--workspace <PATH>` with a relative path.
        let ws_out = run_ord_with_env(
            &ord,
            &[
                "pr",
                "checkout",
                "42",
                "--workspace",
                "../pr-42-review",
                "--json",
            ],
            &[("ORD_GH", Some(gh.as_os_str()))],
        );
        assert!(
            ws_out.status.success(),
            "stdout={} stderr={}",
            stdout(&ws_out),
            stderr(&ws_out)
        );
        let ws_json = stdout(&ws_out);
        assert!(ws_json.contains("\"isolated\":true"), "{ws_json}");
        assert!(
            ws_json.contains("\"workspace\":\"pr-42-review\""),
            "{ws_json}"
        );
        assert!(ws_json.contains("\"colocated_synced\":true"), "{ws_json}");
        assert!(ws_json.contains("\"warnings\":[]"), "{ws_json}");

        let ws_root = ord.work().join("../pr-42-review");
        assert!(ws_root.join(".ord").is_dir());
        assert_eq!(
            fs::read_to_string(ws_root.join("pr-42.txt")).unwrap(),
            "from pr 42\n"
        );
        // Primary workspace is completely untouched.
        assert_eq!(
            fs::read_to_string(ord.work().join("wip.txt")).unwrap(),
            "unsaved local work\n"
        );
        assert!(!ord.work().join("pr-42.txt").exists());

        let recorded_cwd = fs::canonicalize(read_log(&cwd_log).lines().next().unwrap()).unwrap();
        assert_eq!(recorded_cwd, fs::canonicalize(&ws_root).unwrap());
        assert!(read_log(&gh_log).contains("pr checkout 42 --repo acme/widgets"));

        // 2. `--isolated` creates `.ord/pr-workspaces/pr-77`.
        let iso1 = run_ord_with_env(
            &ord,
            &["pr", "checkout", "77", "--isolated", "--json"],
            &[("ORD_GH", Some(gh.as_os_str()))],
        );
        assert!(
            iso1.status.success(),
            "stdout={} stderr={}",
            stdout(&iso1),
            stderr(&iso1)
        );
        let iso1_json = stdout(&iso1);
        assert!(iso1_json.contains("\"isolated\":true"), "{iso1_json}");
        assert!(iso1_json.contains("\"workspace\":\"pr-77\""), "{iso1_json}");
        let iso1_root = ord.work().join(".ord/pr-workspaces/pr-77");
        assert!(iso1_root.join(".ord").is_dir());
        assert_eq!(
            fs::read_to_string(iso1_root.join("pr-77.txt")).unwrap(),
            "from pr 77\n"
        );

        // 3. Running `--isolated` again for the same PR number allocates a unique suffix.
        let iso2 = run_ord_with_env(
            &ord,
            &["pr", "checkout", "77", "--isolated"],
            &[("ORD_GH", Some(gh.as_os_str()))],
        );
        assert!(
            iso2.status.success(),
            "stdout={} stderr={}",
            stdout(&iso2),
            stderr(&iso2)
        );
        let iso2_human = stdout(&iso2);
        assert!(
            iso2_human.contains("Checked out PR #77 in acme/widgets into workspace pr-77-2"),
            "{iso2_human}"
        );
        let iso2_root = ord.work().join(".ord/pr-workspaces/pr-77-2");
        assert!(iso2_root.join(".ord").is_dir());
        assert_eq!(
            fs::read_to_string(ord.work().join("wip.txt")).unwrap(),
            "unsaved local work\n"
        );
    }

    #[test]
    fn cli_pr_checkout_dirty_guard_force_and_dry_run_json() {
        let ord = colocated_with_remote("pr-co-guard", "git@github.com:acme/widgets.git");
        let tools = TestDir::new_executable("pr-co-guard-tools");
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

        // Dry-run `--isolated --json` must not create a workspace or invoke `gh`.
        let dry_iso = run_ord_with_env(
            &ord,
            &["pr", "checkout", "42", "--isolated", "--dry-run", "--json"],
            &[("ORD_GH", Some(gh.as_os_str()))],
        );
        assert!(
            dry_iso.status.success(),
            "stdout={} stderr={}",
            stdout(&dry_iso),
            stderr(&dry_iso)
        );
        let dry_iso_json = stdout(&dry_iso);
        assert!(dry_iso_json.contains("\"dry_run\":true"), "{dry_iso_json}");
        assert!(dry_iso_json.contains("\"isolated\":true"), "{dry_iso_json}");
        assert!(
            dry_iso_json.contains("\"workspace\":\"pr-42\""),
            "{dry_iso_json}"
        );
        assert!(
            dry_iso_json.contains("pr-workspaces/pr-42"),
            "{dry_iso_json}"
        );
        assert!(
            dry_iso_json.contains("\"command\":[\"gh\",\"pr\",\"checkout\",\"42\""),
            "{dry_iso_json}"
        );
        assert!(!ord.work().join(".ord/pr-workspaces/pr-42").exists());
        assert!(!gh_log.exists());

        // Dry-run `--workspace` human output prints the planned workspace path.
        let dry_ws_human = run_ord_with_env(
            &ord,
            &[
                "pr",
                "checkout",
                "42",
                "--workspace",
                "../dry-ws",
                "--dry-run",
            ],
            &[("ORD_GH", Some(gh.as_os_str()))],
        );
        assert!(dry_ws_human.status.success(), "{dry_ws_human:?}");
        let dry_ws_text = stdout(&dry_ws_human);
        assert!(
            dry_ws_text.contains("Would check out PR #42 in acme/widgets into workspace dry-ws"),
            "{dry_ws_text}"
        );
        assert!(!ord.work().join("../dry-ws").exists());
        assert!(!gh_log.exists());

        // Clean in-place checkout succeeds and preserves existing JSON keys plus `isolated: false`.
        let clean_in_place = run_ord_with_env(
            &ord,
            &["pr", "checkout", "42", "--json"],
            &[("ORD_GH", Some(gh.as_os_str()))],
        );
        assert!(clean_in_place.status.success(), "{clean_in_place:?}");
        let clean_json = stdout(&clean_in_place);
        assert!(clean_json.contains("\"isolated\":false"), "{clean_json}");
        assert!(clean_json.contains("\"workspace\":null"), "{clean_json}");
        assert!(
            clean_json.contains("\"workspace_path\":null"),
            "{clean_json}"
        );

        // Dirty working copy refuses in-place checkout with an actionable hint.
        let _ = fs::remove_file(&gh_log);
        fs::write(ord.work().join("dirty.txt"), "unsaved edit\n").unwrap();
        let refused = run_ord_with_env(
            &ord,
            &["pr", "checkout", "42"],
            &[("ORD_GH", Some(gh.as_os_str()))],
        );
        assert!(!refused.status.success(), "dirty checkout must fail");
        let err_msg = stderr(&refused);
        assert!(err_msg.contains("--workspace"), "{err_msg}");
        assert!(err_msg.contains("--isolated"), "{err_msg}");
        assert!(err_msg.contains("ord save"), "{err_msg}");
        assert!(err_msg.contains("ord stash push"), "{err_msg}");
        assert!(err_msg.contains("--force"), "{err_msg}");
        assert!(!gh_log.exists(), "dirty guard must block gh invocation");

        // `--force` bypasses the dirty-tree guard.
        let forced = run_ord_with_env(
            &ord,
            &["pr", "checkout", "42", "--force"],
            &[("ORD_GH", Some(gh.as_os_str()))],
        );
        assert!(
            forced.status.success(),
            "stdout={} stderr={}",
            stdout(&forced),
            stderr(&forced)
        );
        assert!(read_log(&gh_log).contains("pr checkout 42 --repo acme/widgets"));
    }

    #[test]
    fn cli_pr_checkout_rollback_on_failure_and_edge_cases() {
        let ord = colocated_with_remote("pr-co-rb", "git@github.com:acme/widgets.git");
        let tools = TestDir::new_executable("pr-co-rb-tools");
        let failing_gh = write_executable(
            &tools,
            "fail-gh.sh",
            r#"#!/bin/sh
echo "pull request #99 not found" >&2
exit 1
"#,
        );

        // 1. Forge CLI failure rolls back the newly created `--isolated` workspace.
        let failed = run_ord_with_env(
            &ord,
            &["pr", "checkout", "99", "--isolated"],
            &[("ORD_GH", Some(failing_gh.as_os_str()))],
        );
        assert!(!failed.status.success());
        assert!(
            stderr(&failed).contains("pull request #99 not found"),
            "{}",
            stderr(&failed)
        );
        assert!(
            !ord.work().join(".ord/pr-workspaces/pr-99").exists(),
            "failed isolated checkout must remove workspace directory"
        );
        let ws_list = stdout(&ok_ord_in_process(&ord, &["workspace", "list", "--json"]));
        assert!(
            !ws_list.contains("\"pr-99\""),
            "failed isolated checkout must remove workspace from View: {ws_list}"
        );

        // 2. `--workspace` combined with `--isolated` is rejected by clap.
        let conflict = run_ord_with_env(
            &ord,
            &[
                "pr",
                "checkout",
                "42",
                "--isolated",
                "--workspace",
                "../conflict-ws",
            ],
            &[("ORD_GH", Some(failing_gh.as_os_str()))],
        );
        assert!(!conflict.status.success());
        assert!(
            stderr(&conflict).contains("cannot be used with"),
            "{}",
            stderr(&conflict)
        );

        // 3. Non-colocated repository rejects isolated checkout.
        let non_colocated = OrdHarness::sharing_keys("pr-co-non-coloc", shared_keys());
        let _ = ok_ord_in_process(&non_colocated, &["init", "--no-git"]);
        let rejected = run_ord_with_env(
            &non_colocated,
            &[
                "pr",
                "checkout",
                "42",
                "--isolated",
                "--forge",
                "github",
                "--repo",
                "acme/widgets",
            ],
            &[("ORD_GH", Some(failing_gh.as_os_str()))],
        );
        assert!(!rejected.status.success());
        assert!(
            stderr(&rejected).contains("colocated"),
            "{}",
            stderr(&rejected)
        );
    }
}
