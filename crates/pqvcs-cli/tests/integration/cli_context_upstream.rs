//! Integration tests verifying zero-subprocess in-process upstream resolution
//! and `BridgeContext` reuse in `ord branch list` and `ord context`.

#[cfg(unix)]
#[test]
fn colocated_branch_list_and_context_use_in_process_upstreams_and_bridge_cache() {
    use std::collections::BTreeMap;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::process::Command;

    use pqvcs_cli_test_support::git::colocated_with_untracked_bare_origin;
    use pqvcs_cli_test_support::{stderr, stdout};

    use super::cli_context::{JsonParser, JsonVal};
    use crate::in_process_runner::OrdHarnessInProcessExt;

    let (ord, _bare) = colocated_with_untracked_bare_origin("context-branch-in-process-upstream");
    let work = ord.work();

    let run_git = |args: &[&str], ts: u64| -> String {
        let out = Command::new("git")
            .args(args)
            .current_dir(&work)
            .env("GIT_AUTHOR_DATE", format!("{ts} +0000"))
            .env("GIT_AUTHOR_NAME", "Ord Test Author")
            .env("GIT_AUTHOR_EMAIL", "author@example.com")
            .env("GIT_COMMITTER_NAME", "Ord Test Committer")
            .env("GIT_COMMITTER_EMAIL", "committer@example.com")
            .env("GIT_COMMITTER_DATE", format!("{ts} +0000"))
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };

    // Set up 3 tracked branches:
    // - main: up-to-date with origin/main
    // - diverged: ahead 2, behind 1 vs origin/diverged
    // - gone-branch: tracks missing origin/gone-branch
    let main_sha = run_git(&["rev-parse", "refs/heads/main"], 1_700_000_000);
    let base_ts: u64 = run_git(&["show", "-s", "--format=%ct", &main_sha], 1_700_000_000)
        .parse()
        .expect("parse main commit timestamp");
    run_git(
        &["update-ref", "refs/remotes/origin/main", &main_sha],
        base_ts + 1,
    );
    run_git(
        &["branch", "--set-upstream-to=origin/main", "main"],
        base_ts + 1,
    );

    run_git(&["checkout", "-b", "diverged", &main_sha], base_ts + 2);
    fs::write(work.join("rem.txt"), "rem\n").unwrap();
    run_git(&["add", "rem.txt"], base_ts + 3);
    run_git(&["commit", "-m", "rem"], base_ts + 3);
    let div_rem_sha = run_git(&["rev-parse", "HEAD"], base_ts + 3);
    run_git(
        &["update-ref", "refs/remotes/origin/diverged", &div_rem_sha],
        base_ts + 3,
    );
    run_git(&["reset", "--hard", &main_sha], base_ts + 3);
    fs::write(work.join("loc1.txt"), "loc1\n").unwrap();
    run_git(&["add", "loc1.txt"], base_ts + 4);
    run_git(&["commit", "-m", "loc1"], base_ts + 4);
    fs::write(work.join("loc2.txt"), "loc2\n").unwrap();
    run_git(&["add", "loc2.txt"], base_ts + 5);
    run_git(&["commit", "-m", "loc2"], base_ts + 5);
    run_git(
        &["branch", "--set-upstream-to=origin/diverged", "diverged"],
        base_ts + 5,
    );

    run_git(&["checkout", "-b", "gone-branch", &main_sha], base_ts + 6);
    run_git(
        &["config", "branch.gone-branch.remote", "origin"],
        base_ts + 6,
    );
    run_git(
        &[
            "config",
            "branch.gone-branch.merge",
            "refs/heads/gone-branch",
        ],
        base_ts + 6,
    );
    run_git(&["checkout", "main"], base_ts + 7);

    // Set up logging Git wrapper and warm `.ord/git/` caches with one `ord status`.
    let wrapper_dir = work.parent().unwrap().join("git-log-wrap");
    fs::create_dir_all(&wrapper_dir).unwrap();
    let log_file = wrapper_dir.join("git.log");
    let wrapper = wrapper_dir.join("git-wrapper.sh");
    fs::write(
        &wrapper,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\nexec git \"$@\"\n",
            log_file.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).unwrap();

    let warm =
        ord.run_in_process_with_env(&work, ["status"], &[("ORD_GIT", Some(wrapper.as_os_str()))]);
    assert_eq!(warm.status.code(), Some(0), "{}", stderr(&warm));

    // Snapshot `.ord/` files to verify strict read-only behavior.
    fn snapshot_ord_tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
        let mut out = BTreeMap::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            for entry in fs::read_dir(&dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.is_file() {
                    let rel = path
                        .strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .into_owned();
                    out.insert(rel, fs::read(&path).unwrap());
                }
            }
        }
        out
    }

    let ord_dir = work.join(".ord");
    let before_ord = snapshot_ord_tree(&ord_dir);

    // 1. `ord branch list --json`, `ord branch list -v`, `ord context --json`, and
    //    `ord context --json --section branches` must all spawn 0 Git child processes.
    for args in [
        &["branch", "list", "--json"][..],
        &["branch", "list", "-v"][..],
        &["context", "--json"][..],
        &["context", "--json", "--section", "branches"][..],
    ] {
        let _ = fs::remove_file(&log_file);
        let out =
            ord.run_in_process_with_env(&work, args, &[("ORD_GIT", Some(wrapper.as_os_str()))]);
        assert_eq!(out.status.code(), Some(0), "{args:?}: {}", stderr(&out));
        let log = fs::read_to_string(&log_file).unwrap_or_default();
        assert!(
            log.is_empty(),
            "expected 0 Git child processes for {args:?}, got:\n{log}"
        );

        if args.contains(&"--json") {
            let parsed = JsonParser::parse(&stdout(&out)).expect("valid json");
            let branches = if args[0] == "branch" {
                parsed
                    .get("data")
                    .and_then(|d| d.get("branches"))
                    .and_then(JsonVal::as_arr)
                    .expect("branch list branches array")
            } else {
                parsed
                    .get("data")
                    .and_then(|d| d.get("branches"))
                    .and_then(|b| b.get("branches"))
                    .and_then(JsonVal::as_arr)
                    .expect("context branches array")
            };
            let by_name = |name: &str| {
                branches
                    .iter()
                    .find(|b| b.get("name").and_then(JsonVal::as_str) == Some(name))
                    .and_then(|b| b.get("upstream"))
                    .unwrap_or_else(|| panic!("missing upstream for {name} in {args:?}"))
            };

            let main_up = by_name("main");
            assert_eq!(
                main_up.get("name").and_then(JsonVal::as_str),
                Some("origin/main")
            );
            assert_eq!(main_up.get("ahead").and_then(JsonVal::as_i64), Some(0));
            assert_eq!(main_up.get("behind").and_then(JsonVal::as_i64), Some(0));
            assert_eq!(main_up.get("gone").and_then(JsonVal::as_bool), Some(false));

            let div_up = by_name("diverged");
            assert_eq!(
                div_up.get("name").and_then(JsonVal::as_str),
                Some("origin/diverged")
            );
            assert_eq!(div_up.get("ahead").and_then(JsonVal::as_i64), Some(2));
            assert_eq!(div_up.get("behind").and_then(JsonVal::as_i64), Some(1));
            assert_eq!(div_up.get("gone").and_then(JsonVal::as_bool), Some(false));

            let gone_up = by_name("gone-branch");
            assert_eq!(
                gone_up.get("name").and_then(JsonVal::as_str),
                Some("origin/gone-branch")
            );
            assert_eq!(gone_up.get("ahead").and_then(JsonVal::as_i64), Some(0));
            assert_eq!(gone_up.get("behind").and_then(JsonVal::as_i64), Some(0));
            assert_eq!(gone_up.get("gone").and_then(JsonVal::as_bool), Some(true));
        }
    }

    let after_ord = snapshot_ord_tree(&ord_dir);
    assert_eq!(
        before_ord, after_ord,
        "ord branch list / ord context must not modify any file under .ord/"
    );

    // 2. Verify `ord context --json` with both `status` and `branches` enabled
    //    reads `GitConfig` and `GitState` at most once through `BridgeContext`.
    #[cfg(debug_assertions)]
    {
        pqvcs_cli_git::git::config::reset_find_and_read_count();
        pqvcs_cli_git::git::refs::reset_read_state_count();
        let out = ord.run_in_process(["context", "--json"]);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
        assert!(
            pqvcs_cli_git::git::config::find_and_read_count() <= 1,
            "expected at most 1 GitConfig load in ord context, got {}",
            pqvcs_cli_git::git::config::find_and_read_count()
        );
        assert!(
            pqvcs_cli_git::git::refs::read_state_count() <= 1,
            "expected at most 1 GitState read in ord context, got {}",
            pqvcs_cli_git::git::refs::read_state_count()
        );
    }
}
