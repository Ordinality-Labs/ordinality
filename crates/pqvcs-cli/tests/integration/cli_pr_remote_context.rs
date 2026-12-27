//! Integration tests verifying that warm `ord pr` commands resolve remote,
//! ref, and stack state in process without spawning `git` subprocesses.

#[cfg(unix)]
mod unix_pr_remote_context_tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    use pqvcs_cli_test_support::git::{git_ok, init_git, ok_ord_in_process, ord_command};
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

    fn write_executable(dir: &TestDir, name: &str, script: &str) -> PathBuf {
        let path = dir.path().join(name);
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    #[test]
    fn warm_pr_commands_and_stack_create_spawn_zero_git_processes() {
        let ord = make_colocated_with_remote("pr-zero-spawn", "git@github.com:acme/widgets.git");
        let tools = TestDir::new_executable("pr-zero-spawn-tools");

        // Create a 2-branch stack.
        git_ok(&ord, &["checkout", "-q", "-b", "feat/one"]);
        fs::write(ord.work().join("one.txt"), "1\n").unwrap();
        ok_ord_in_process(&ord, &["save", "-m", "Add one"]);
        git_ok(&ord, &["checkout", "-q", "-b", "feat/two"]);
        fs::write(ord.work().join("two.txt"), "2\n").unwrap();
        ok_ord_in_process(&ord, &["save", "-m", "Add two"]);

        let gh = write_executable(
            &tools,
            "fake-gh.sh",
            r#"#!/bin/sh
set -eu
if [ "$1" = "pr" ] && [ "$2" = "list" ]; then
  printf '42\tAdd one\tOPEN\talice\tmain\tfeat/one\tdeadbeef01\thttps://github.com/acme/widgets/pull/42\n'
  exit 0
fi
if [ "$1" = "pr" ] && [ "$2" = "view" ]; then
  printf '42\tAdd one\tOPEN\talice\tmain\tfeat/one\tdeadbeef01\thttps://github.com/acme/widgets/pull/42\tbody\tfalse\n'
  exit 0
fi
exit 0
"#,
        );

        let real_git = pqvcs_cli_git::git::binary::Git::find(&ord.work())
            .unwrap()
            .exe()
            .to_path_buf();
        let marker = tools.path().join("arm-no-git");
        let git_wrapper = write_executable(
            &tools,
            "git-wrapper.sh",
            &format!(
                "#!/bin/sh\nif [ -e \"{}\" ]; then\n  echo \"unexpected git spawn: $*\" >&2\n  exit 42\nfi\nexec \"{}\" \"$@\"\n",
                marker.display(),
                real_git.display()
            ),
        );

        // Warm config-cache with the wrapper executable.
        let warm = ord_command(&ord, &["git", "sync"])
            .env("ORD_GIT", &git_wrapper)
            .output()
            .unwrap();
        assert!(warm.status.success(), "{warm:?}");

        // Arm the kill-switch: any git subprocess spawn fails loudly.
        fs::write(&marker, b"1").unwrap();

        let list_out = ord_command(&ord, &["pr", "list"])
            .env("ORD_GIT", &git_wrapper)
            .env("ORD_GH", &gh)
            .output()
            .unwrap();
        assert!(
            list_out.status.success(),
            "warm ord pr list must spawn zero git processes: {list_out:?}"
        );

        let view_out = ord_command(&ord, &["pr", "view", "42", "--no-diff"])
            .env("ORD_GIT", &git_wrapper)
            .env("ORD_GH", &gh)
            .output()
            .unwrap();
        assert!(
            view_out.status.success(),
            "warm ord pr view must spawn zero git processes: {view_out:?}"
        );

        let check_out = ord_command(&ord, &["pr", "check", "--stack", "--json"])
            .env("ORD_GIT", &git_wrapper)
            .output()
            .unwrap();
        assert!(
            check_out.status.success(),
            "warm ord pr check --stack must spawn zero git processes:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&check_out.stdout),
            String::from_utf8_lossy(&check_out.stderr)
        );

        let create_out = ord_command(&ord, &["pr", "create", "--stack", "--push", "--dry-run"])
            .env("ORD_GIT", &git_wrapper)
            .env("ORD_GH", &gh)
            .output()
            .unwrap();
        assert!(
            create_out.status.success(),
            "warm ord pr create --stack --push --dry-run must spawn zero git processes:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&create_out.stdout),
            String::from_utf8_lossy(&create_out.stderr)
        );
        let text = stdout(&create_out);
        assert!(text.contains("feat/one"), "{text}");
        assert!(text.contains("feat/two"), "{text}");
    }
}
