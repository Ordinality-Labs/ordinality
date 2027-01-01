//! CLI examples for Git-aware status, log and who output.

mod tests {
    use std::ffi::OsStr;
    use std::fs;
    use std::process::Command;

    use crate::cli_git_colocate::git_ok;
    #[cfg(unix)]
    use crate::in_process_runner::OrdHarnessInProcessExt;
    use crate::in_process_runner::{ok_ord_in_process, run_ord_in_process_with_env};
    use pqvcs_cli_test_support::git::{
        colocated_repo, colocated_with_save_repo, git, init_git, isolate_git,
    };
    #[cfg(not(windows))]
    use pqvcs_cli_test_support::git::{colocated_with_bare_origin, disable_git_maintenance_at};
    use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

    fn save(ord: &OrdHarness, path: &str, bytes: &[u8], message: &str) {
        fs::write(ord.work().join(path), bytes).unwrap();
        crate::in_process_runner::ok_ord_in_process(ord, &["save", "-m", message]);
    }

    fn git_prefix(ord: &OrdHarness, rev: &str) -> String {
        let id = git_ok(ord, &["rev-parse", rev]);
        let id = String::from_utf8(id).unwrap();
        id.trim().chars().take(12).collect()
    }

    #[test]
    fn status_labels_a_crlf_only_change_git_sees_as_unchanged() {
        let ord = OrdHarness::shared("git-status-crlf-only");
        init_git(&ord, "true");
        crate::in_process_runner::ok_ord_in_process(&ord, &["init"]);
        save(&ord, "a.txt", b"one\ntwo\n", "LF bytes");
        fs::write(ord.work().join("a.txt"), b"one\r\ntwo\r\n").unwrap();

        let out = crate::in_process_runner::ok_ord_in_process(&ord, &["status"]);
        let text = stdout(&out);
        assert!(
            text.contains("  modified a.txt (line endings only (Git sees no change))\n"),
            "{text}"
        );
        let diff = git(&ord, ["diff", "--quiet"]);
        assert!(
            diff.status.success(),
            "Git's clean conversion removes the CRLF-only difference: {diff:?}"
        );
    }

    #[test]
    fn status_shows_branch_detached_head_and_a_bridge_off_reason() {
        let ord = colocated_with_save_repo("git-status-head-state");
        let prefix = git_prefix(&ord, "HEAD");

        let attached = crate::in_process_runner::ok_ord_in_process(&ord, &["status"]);
        let text = stdout(&attached);
        assert!(text.contains("  branch: main\n"), "{text}");
        assert!(text.contains(&format!("  HEAD: {prefix}\n")), "{text}");

        let detach = git(&ord, ["checkout", "-q", "--detach", "HEAD"]);
        assert!(detach.status.success(), "{detach:?}");
        let detached = crate::in_process_runner::ok_ord_in_process(&ord, &["status"]);
        let text = stdout(&detached);
        assert!(
            text.contains(&format!("  detached HEAD: {prefix}\n")),
            "{text}"
        );

        let missing_git = ord.dir().join("missing-git");
        let missing = run_ord_in_process_with_env(
            &ord,
            &ord.work(),
            ["status"],
            &[("ORD_GIT", Some(missing_git.as_os_str()))],
        );
        assert!(missing.status.success(), "{missing:?}");
        let text = stdout(&missing);
        assert!(
            text.contains(
                "  bridge off: git not found; install or repair Git 2.34 or newer, then run 'ord git sync'"
            ),
            "{text}"
        );
    }

    #[test]
    fn status_escapes_git_ref_names() {
        let ord = colocated_with_save_repo("git-status-escaped-ref");
        let checkout = git(&ord, ["checkout", "-q", "-b", "feature-é"]);
        assert!(checkout.status.success(), "{checkout:?}");

        let status = crate::in_process_runner::ok_ord_in_process(&ord, &["status"]);
        let text = stdout(&status);
        assert!(text.contains("  branch: feature-é\n"), "{text}");
        assert!(!text.contains("\\xc3\\xa9"), "{text}");

        let bidi = git(&ord, ["checkout", "-q", "-b", "feature-\u{202e}spoof"]);
        assert!(bidi.status.success(), "{bidi:?}");
        let status = crate::in_process_runner::ok_ord_in_process(&ord, &["status"]);
        let text = stdout(&status);
        assert!(
            text.contains("  branch: feature-\\xe2\\x80\\xaespoof\n"),
            "{text}"
        );
        assert!(!text.contains('\u{202e}'), "{text}");
    }

    #[test]
    fn status_shows_a_pending_index_update() {
        let ord = colocated_with_save_repo("git-status-pending-index");
        let lock = ord.work().join(".git/index.lock");
        fs::write(&lock, b"held by another Git process\n").unwrap();
        fs::write(ord.work().join("note.txt"), b"second\n").unwrap();
        let retry_env = [(
            pqvcs_cli::git::sync::INDEX_RETRY_DELAY_ENV,
            Some(OsStr::new("0")),
        )];
        let saved =
            run_ord_in_process_with_env(&ord, &ord.work(), ["save", "-m", "second"], &retry_env);
        assert!(saved.status.success(), "{saved:?}");
        assert!(
            stderr(&saved).contains("Git index update is pending"),
            "{saved:?}"
        );

        let status = run_ord_in_process_with_env(&ord, &ord.work(), ["status"], &retry_env);
        assert!(status.status.success(), "{status:?}");
        let text = stdout(&status);
        assert!(
            text.contains(
                "  index update: pending; it will retry at the start of the next command\n"
            ),
            "{text}"
        );
        fs::remove_file(&lock).unwrap();
        crate::in_process_runner::ok_ord_in_process(&ord, &["git", "sync"]);
    }

    #[test]
    fn status_lists_git_sparse_checkout_paths_without_deleting_them() {
        let ord = colocated_repo("git-status-sparse-paths");
        save(&ord, "keep.txt", b"keep\n", "keep");
        save(&ord, "outside.txt", b"outside\n", "outside");

        fs::write(ord.work().join(".git/info/sparse-checkout"), b"keep.txt\n").unwrap();
        let mark = git(&ord, ["update-index", "--skip-worktree", "outside.txt"]);
        assert!(mark.status.success(), "{mark:?}");
        fs::remove_file(ord.work().join("outside.txt")).unwrap();

        let status = crate::in_process_runner::ok_ord_in_process(&ord, &["status"]);
        let text = stdout(&status);
        assert!(
            text.contains("  outside Git's sparse checkout:\n"),
            "{text}"
        );
        assert!(text.contains("    outside.txt\n"), "{text}");
        assert!(!text.contains("deleted outside.txt"), "{text}");
    }

    #[cfg(unix)]
    #[test]
    fn status_in_sparse_repo_parses_index_once_and_spawns_no_ls_files() {
        let ord = colocated_repo("git-status-sparse-in-process");
        save(&ord, "keep.txt", b"keep\n", "keep");
        save(&ord, "outside.txt", b"outside\n", "outside");

        fs::write(ord.work().join(".git/info/sparse-checkout"), b"keep.txt\n").unwrap();
        let mark = git(&ord, ["update-index", "--skip-worktree", "outside.txt"]);
        assert!(mark.status.success(), "{mark:?}");
        fs::remove_file(ord.work().join("outside.txt")).unwrap();

        let log = ord.dir().join("status-git-spawns.log");
        let real_git = pqvcs_cli_git::git::binary::find_on_path().unwrap();
        let bin_dir =
            pqvcs_cli_git::git::binary::test_support::TestDir::new_executable("status-sparse-log");
        let shim = pqvcs_cli_git::git::binary::test_support::fake_git(
            bin_dir.path(),
            "git-status-sparse-log",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\nexec {} \"$@\"\n",
                pqvcs_cli_git::git::binary::test_support::shell_quote(&log),
                pqvcs_cli_git::git::binary::test_support::shell_quote(&real_git),
            ),
            "",
        );

        #[cfg(debug_assertions)]
        let _ = pqvcs_cli_git::git::index::dirc::take_dirc_parse_count();

        let status = ord.run_in_process_with_env(
            &ord.work(),
            ["status"],
            &[("ORD_GIT", Some(shim.as_os_str()))],
        );
        assert!(status.status.success(), "{status:?}");
        let text = stdout(&status);
        assert!(
            text.contains("  outside Git's sparse checkout:\n"),
            "{text}"
        );
        assert!(text.contains("    outside.txt\n"), "{text}");

        #[cfg(debug_assertions)]
        assert_eq!(
            pqvcs_cli_git::git::index::dirc::take_dirc_parse_count(),
            1,
            "ord status in a sparse repo must parse .git/index at most once"
        );

        let invocations = fs::read_to_string(&log).unwrap_or_default();
        assert!(
            !invocations.contains("ls-files"),
            "ord status in a sparse DIRC v3 repo must spawn zero git ls-files processes:\n{invocations}"
        );
    }

    fn make_drift(ord: &OrdHarness) {
        fs::write(ord.work().join("ord-side.txt"), b"ord side\n").unwrap();
        let missing_git = ord.dir().join("missing-git");
        let save = run_ord_in_process_with_env(
            ord,
            &ord.work(),
            ["save", "-m", "ord side"],
            &[("ORD_GIT", Some(missing_git.as_os_str()))],
        );
        assert!(save.status.success(), "{save:?}");
        fs::write(ord.work().join("git-side.txt"), b"git side\n").unwrap();
        let add = git(ord, ["add", "git-side.txt"]);
        assert!(add.status.success(), "{add:?}");
        let commit = git(ord, ["commit", "-q", "-m", "losing git commit"]);
        assert!(commit.status.success(), "{commit:?}");
        ok_ord_in_process(ord, &["git", "sync"]);
    }

    #[test]
    fn status_and_log_ops_show_parked_branches_and_sync_ref_changes() {
        let ord = colocated_with_save_repo("git-status-parked-log-ops");
        make_drift(&ord);
        let prefix = git_prefix(&ord, "refs/ord/parked/main/1");

        let status = crate::in_process_runner::ok_ord_in_process(&ord, &["status"]);
        let text = stdout(&status);
        assert!(
            text.contains(&format!(
                "  parked branch parked:main:1: refs/ord/parked/main/1 {prefix}\n"
            )),
            "{text}"
        );

        let ops = crate::in_process_runner::ok_ord_in_process(&ord, &["log", "--ops"]);
        let text = stdout(&ops);
        assert!(text.contains("git import"), "{text}");
        assert!(text.contains("imported 1 commit"), "{text}");
        assert!(text.contains("git export"), "{text}");
        assert!(text.contains("refs/heads/main"), "{text}");
        assert!(text.contains("refs/ord/parked/main/1"), "{text}");
    }

    fn make_drift_named(ord: &OrdHarness, tag: &str) {
        let ord_file = format!("ord-side-{tag}.txt");
        let git_file = format!("git-side-{tag}.txt");
        fs::write(ord.work().join(&ord_file), format!("ord side {tag}\n")).unwrap();
        let missing_git = ord.dir().join("missing-git");
        let msg = format!("ord side {tag}");
        let save = run_ord_in_process_with_env(
            ord,
            &ord.work(),
            ["save", "-m", &msg],
            &[("ORD_GIT", Some(missing_git.as_os_str()))],
        );
        assert!(save.status.success(), "{save:?}");
        fs::write(ord.work().join(&git_file), format!("git side {tag}\n")).unwrap();
        let add = git(ord, ["add", &git_file]);
        assert!(add.status.success(), "{add:?}");
        let commit = git(
            ord,
            ["commit", "-q", "-m", &format!("losing git commit {tag}")],
        );
        assert!(commit.status.success(), "{commit:?}");
        ok_ord_in_process(ord, &["git", "sync"]);
    }

    #[test]
    fn status_text_and_json_resolve_percent_encoded_parked_refs() {
        let ord = colocated_with_save_repo("git-status-parked-encoded");
        let cases = [
            (
                "slash",
                "feature/sub",
                "parked:feature/sub:1",
                "refs/ord/parked/feature%2Fsub/1",
            ),
            (
                "percent",
                "100%done",
                "parked:100%done:1",
                "refs/ord/parked/100%25done/1",
            ),
            (
                "both",
                "team/50%off",
                "parked:team/50%off:1",
                "refs/ord/parked/team%2F50%25off/1",
            ),
        ];

        for (tag, branch, _, _) in cases {
            let checkout = git(&ord, ["checkout", "-q", "-b", branch]);
            assert!(checkout.status.success(), "{checkout:?}");
            ok_ord_in_process(&ord, &["git", "sync"]);
            make_drift_named(&ord, tag);
        }

        let text_out = ok_ord_in_process(&ord, &["status"]);
        let text = stdout(&text_out);
        assert!(!text.contains("(no Git ref yet)"), "{text}");

        let json_out = ok_ord_in_process(&ord, &["status", "--json"]);
        let json = stdout(&json_out);

        for (_, _, parked_branch, expected_ref) in cases {
            let full_oid = String::from_utf8(git_ok(&ord, &["rev-parse", expected_ref]))
                .unwrap()
                .trim()
                .to_owned();
            let prefix: String = full_oid.chars().take(12).collect();

            assert!(
                text.contains(&format!(
                    "  parked branch {parked_branch}: {expected_ref} {prefix}\n"
                )),
                "missing text parked entry for {parked_branch}:\n{text}"
            );
            assert!(
                json.contains(&format!(
                    "{{\"name\":\"{parked_branch}\",\"git_ref\":\"{expected_ref}\",\"git_oid\":\"{full_oid}\",\"git_oid_prefix\":\"{prefix}\","
                )),
                "missing JSON parked entry for {parked_branch}:\n{json}"
            );
        }
    }

    #[test]
    fn log_and_who_show_git_ids_and_unverified_git_identities_escaped() {
        let ord = colocated_with_save_repo("git-log-unverified");
        fs::write(ord.work().join("seen.txt"), b"seen in git\n").unwrap();
        let add = git(&ord, ["add", "seen.txt"]);
        assert!(add.status.success(), "{add:?}");
        let message = "imported \u{1b}[31mmessage";
        let mut commit = Command::new("git");
        commit
            .current_dir(ord.work())
            .args(["commit", "-q", "-m", message]);
        isolate_git(&mut commit, &ord);
        commit
            .env("GIT_AUTHOR_NAME", "Bad \u{1b}Name")
            .env("GIT_COMMITTER_NAME", "C\u{1b}D");
        let commit = commit.output().unwrap();
        assert!(commit.status.success(), "{commit:?}");
        let prefix = git_prefix(&ord, "HEAD");
        crate::in_process_runner::ok_ord_in_process(&ord, &["git", "sync"]);

        for args in [&["log"][..], &["who", "seen.txt"][..]] {
            let out = crate::in_process_runner::ok_ord_in_process(&ord, args);
            let text = stdout(&out);
            let git_id = format!(" git:{prefix} ");
            let row = text
                .lines()
                .find(|line| line.contains(&git_id))
                .unwrap_or_else(|| panic!("no Git revision row: {text}"));
            assert!(row.contains(" you "), "{row}");
            assert!(
                text.contains("git author Bad \\x1bName <author@ord.invalid>"),
                "{text}"
            );
            assert!(
                text.contains("git committer C\\x1bD <committer@ord.invalid>"),
                "{text}"
            );
            assert!(text.matches("(unverified)").count() >= 2, "{text}");
            assert!(text.contains("imported \\x1b[31mmessage"), "{text}");
            assert!(!text.contains('\u{1b}'), "{text}");
        }

        let ops = crate::in_process_runner::ok_ord_in_process(&ord, &["log", "--ops"]);
        let text = stdout(&ops);
        assert!(text.contains("git import"), "{text}");
        assert!(text.contains("imported 1 commit"), "{text}");
        assert!(text.contains("refs/heads/main"), "{text}");
    }

    #[test]
    fn log_matches_non_ascii_git_author_and_description() {
        let ord = colocated_with_save_repo("git-log-utf8-author");
        fs::write(ord.work().join("café.txt"), "héllo café\n").unwrap();
        let add = git(&ord, ["add", "café.txt"]);
        assert!(add.status.success(), "{add:?}");

        let mut commit = Command::new("git");
        commit
            .current_dir(ord.work())
            .args(["commit", "-q", "-m", "Add café résumé"]);
        isolate_git(&mut commit, &ord);
        commit
            .env("GIT_AUTHOR_NAME", "René 日本語")
            .env("GIT_COMMITTER_NAME", "René 日本語");
        let commit = commit.output().unwrap();
        assert!(commit.status.success(), "{commit:?}");
        crate::in_process_runner::ok_ord_in_process(&ord, &["git", "sync"]);

        for args in [
            &["log", "--author", "rené"][..],
            &["log", "--author", "RENÉ"][..],
            &["log", "-r", "ancestors(@)", "--author", "日本語"][..],
            &["log", "-r", "author(\"rené\")"][..],
            &["log", "-r", "author(\"RENÉ 日本語\")"][..],
            &["log", "--grep", "café"][..],
            &["log", "--grep", "CAFÉ"][..],
            &["log", "-r", "description(\"café\")"][..],
        ] {
            let out = crate::in_process_runner::ok_ord_in_process(&ord, args);
            let text = stdout(&out);
            assert!(
                text.contains("René 日本語 <author@ord.invalid>"),
                "ord {args:?}: {text}"
            );
            assert!(text.contains("Add café résumé"), "ord {args:?}: {text}");
            assert!(!text.contains("\\xc3\\xa9"), "ord {args:?}: {text}");
        }
    }

    #[cfg(not(windows))]
    fn make_counting_git_wrapper(
        dir: &std::path::Path,
        log_path: &std::path::Path,
    ) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let wrapper = dir.join("counting-git.sh");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexec git \"$@\"\n",
            log_path.display()
        );
        fs::write(&wrapper, script).unwrap();
        let mut perms = fs::metadata(&wrapper).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&wrapper, perms).unwrap();
        wrapper
    }

    #[cfg(not(windows))]
    #[test]
    fn init_git_does_not_spawn_duplicate_rev_parse_or_config_list() {
        let ord = OrdHarness::shared("git-init-spawn-budget");
        init_git(&ord, "false");
        fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
        assert!(git(&ord, ["add", "a.txt"]).status.success());
        assert!(git(&ord, ["commit", "-q", "-m", "initial"])
            .status
            .success());

        let log_path = ord.dir().join("init-git-spawns.log");
        let wrapper = make_counting_git_wrapper(ord.dir(), &log_path);
        let init_out = run_ord_in_process_with_env(
            &ord,
            &ord.work(),
            ["init", "--git"],
            &[("ORD_GIT", Some(wrapper.as_os_str()))],
        );
        assert!(init_out.status.success(), "{init_out:?}");

        let lines: Vec<String> = fs::read_to_string(&log_path)
            .unwrap()
            .lines()
            .map(ToOwned::to_owned)
            .collect();
        assert!(
            lines.len() <= 5,
            "expected at most 5 Git spawns on ord init --git, got {}:\n{}",
            lines.len(),
            lines.join("\n")
        );
        let rev_parse_count = lines
            .iter()
            .filter(|line| line.contains("rev-parse --absolute-git-dir"))
            .count();
        let config_list_count = lines
            .iter()
            .filter(|line| line.contains("config -z --list --show-origin"))
            .count();
        assert_eq!(
            rev_parse_count,
            1,
            "expected exactly 1 rev-parse discovery call, got {rev_parse_count}:\n{}",
            lines.join("\n")
        );
        assert_eq!(
            config_list_count,
            1,
            "expected exactly 1 config --list call, got {config_list_count}:\n{}",
            lines.join("\n")
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn clean_reftable_status_spawns_at_most_two_git_processes() {
        let ord = OrdHarness::shared("git-reftable-status-spawn-budget");
        let init_reftable = git(&ord, ["init", "-q", "--template=", "--ref-format=reftable"]);
        if !init_reftable.status.success() {
            // Git older than 2.45 does not support reftable; skip cleanly.
            return;
        }
        disable_git_maintenance_at(&ord.work());
        assert!(git(&ord, ["config", "user.name", "Test"]).status.success());
        assert!(git(&ord, ["config", "user.email", "test@ord.invalid"])
            .status
            .success());
        fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
        assert!(git(&ord, ["add", "a.txt"]).status.success());
        assert!(git(&ord, ["commit", "-q", "-m", "initial"])
            .status
            .success());

        ok_ord_in_process(&ord, &["init", "--git"]);

        let log_path = ord.dir().join("status-reftable-spawns.log");
        let wrapper = make_counting_git_wrapper(ord.dir(), &log_path);
        let wrapper_env = [("ORD_GIT", Some(wrapper.as_os_str()))];

        // Warm config-cache with wrapper path once.
        let warm = run_ord_in_process_with_env(&ord, &ord.work(), ["status"], &wrapper_env);
        assert!(warm.status.success(), "{warm:?}");
        fs::write(&log_path, b"").unwrap();

        // Clean warm status on Reftable must spawn at most 2 Git processes.
        let status = run_ord_in_process_with_env(&ord, &ord.work(), ["status"], &wrapper_env);
        assert!(status.status.success(), "{status:?}");

        let lines: Vec<String> = fs::read_to_string(&log_path)
            .unwrap()
            .lines()
            .map(ToOwned::to_owned)
            .collect();
        assert!(
            lines.len() <= 2,
            "expected at most 2 Git spawns on clean Reftable status, got {}:\n{}",
            lines.len(),
            lines.join("\n")
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn clean_cloned_repo_status_spawns_zero_git_processes() {
        let (ord, _bare) = colocated_with_bare_origin("git-cloned-status-zero-spawns");

        let log_path = ord.dir().join("status-cloned-spawns.log");
        let wrapper = make_counting_git_wrapper(ord.dir(), &log_path);
        let wrapper_env = [("ORD_GIT", Some(wrapper.as_os_str()))];

        // Warm config-cache with wrapper path once.
        let warm = run_ord_in_process_with_env(&ord, &ord.work(), ["status"], &wrapper_env);
        assert!(warm.status.success(), "{warm:?}");
        let warm_out = String::from_utf8_lossy(&warm.stdout).into_owned();
        assert!(
            warm_out.contains("tracking origin/main, up to date"),
            "expected upstream status in warm output:\n{warm_out}"
        );
        fs::write(&log_path, b"").unwrap();

        // Steady-state warm status on cloned repo must spawn 0 Git processes.
        let status = run_ord_in_process_with_env(&ord, &ord.work(), ["status"], &wrapper_env);
        assert!(status.status.success(), "{status:?}");
        let status_out = String::from_utf8_lossy(&status.stdout).into_owned();
        assert!(
            status_out.contains("tracking origin/main, up to date"),
            "expected upstream status in steady-state output:\n{status_out}"
        );

        let lines: Vec<String> = fs::read_to_string(&log_path)
            .unwrap()
            .lines()
            .map(ToOwned::to_owned)
            .collect();
        assert_eq!(
            lines.len(),
            0,
            "expected 0 Git spawns on clean cloned repo status, got {}:\n{}",
            lines.len(),
            lines.join("\n")
        );
    }

    #[test]
    fn blame_ignore_rev_and_ignore_revs_file_resolve_git_commit_shas() {
        let ord = colocated_repo("git-blame-ignore-git-sha");
        save(&ord, "app.txt", b"line1\nline2\n", "initial");
        let first_blame =
            crate::in_process_runner::ok_ord_in_process(&ord, &["blame", "--json", "app.txt"]);
        let first_blame_text = stdout(&first_blame);
        let line1_pos = first_blame_text
            .find("\"line_number\":1,")
            .expect("missing line 1 in blame json");
        let marker = "\"revision\":\"";
        let start = first_blame_text[line1_pos..]
            .find(marker)
            .expect("missing revision in blame json")
            + line1_pos
            + marker.len();
        let end = first_blame_text[start..]
            .find('"')
            .expect("unterminated revision")
            + start;
        let first_rev_hex = first_blame_text[start..end].to_string();

        save(&ord, "app.txt", b"line1\nline2_reformatted\n", "reformat");
        let second_git_sha = String::from_utf8(git_ok(&ord, &["rev-parse", "HEAD"])).unwrap();
        let second_git_sha = second_git_sha.trim().to_string();

        // Ignoring the second commit by its Git SHA should attribute line 2 back to the first rev.
        let out = crate::in_process_runner::ok_ord_in_process(
            &ord,
            &[
                "blame",
                "--json",
                "--ignore-rev",
                &second_git_sha,
                "app.txt",
            ],
        );
        let text = stdout(&out);
        assert!(
            text.contains(&format!("\"revision\":\"{first_rev_hex}\"")),
            "expected line 2 to attribute to first rev {first_rev_hex}: {text}"
        );
        assert_eq!(
            text.matches(&format!("\"revision\":\"{first_rev_hex}\""))
                .count(),
            2,
            "both lines should attribute to first rev after ignoring Git SHA: {text}"
        );

        // Also works via --ignore-revs-file containing the Git SHA.
        fs::write(
            ord.work().join(".git-blame-ignore-revs"),
            format!("# ignore reformat\n{second_git_sha}\n"),
        )
        .unwrap();
        let via_file = crate::in_process_runner::ok_ord_in_process(
            &ord,
            &[
                "blame",
                "--json",
                "--ignore-revs-file",
                ".git-blame-ignore-revs",
                "app.txt",
            ],
        );
        let file_text = stdout(&via_file);
        assert_eq!(
            file_text
                .matches(&format!("\"revision\":\"{first_rev_hex}\""))
                .count(),
            2,
            "both lines should attribute to first rev via ignore-revs-file: {file_text}"
        );
    }
}
