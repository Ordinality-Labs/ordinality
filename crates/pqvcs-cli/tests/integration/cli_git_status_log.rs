//! CLI examples for Git-aware status, log and who output.

mod tests {
    use std::fs;
    use std::process::{Command, Output};

    use crate::cli_git_colocate::{git_ok, ok, ord_command};
    use crate::common::OrdHarness;
    use crate::git_common::{git, init_git, isolate_git};

    fn stdout(out: &Output) -> String {
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn stderr(out: &Output) -> String {
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    fn save(ord: &OrdHarness, path: &str, bytes: &[u8], message: &str) {
        fs::write(ord.work().join(path), bytes).unwrap();
        ok(ord_command(ord, &["save", "-m", message]));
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
        ok(ord_command(&ord, &["init"]));
        save(&ord, "a.txt", b"one\ntwo\n", "LF bytes");
        fs::write(ord.work().join("a.txt"), b"one\r\ntwo\r\n").unwrap();

        let out = ok(ord_command(&ord, &["status"]));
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
        let ord = OrdHarness::shared("git-status-head-state");
        ok(ord_command(&ord, &["init"]));
        save(&ord, "base.txt", b"base\n", "base");
        let prefix = git_prefix(&ord, "HEAD");

        let attached = ok(ord_command(&ord, &["status"]));
        let text = stdout(&attached);
        assert!(text.contains("  branch: main\n"), "{text}");
        assert!(text.contains(&format!("  HEAD: {prefix}\n")), "{text}");

        let detach = git(&ord, ["checkout", "-q", "--detach", "HEAD"]);
        assert!(detach.status.success(), "{detach:?}");
        let detached = ok(ord_command(&ord, &["status"]));
        let text = stdout(&detached);
        assert!(
            text.contains(&format!("  detached HEAD: {prefix}\n")),
            "{text}"
        );

        let mut missing = ord_command(&ord, &["status"]);
        missing.env("ORD_GIT", ord.dir().join("missing-git"));
        let missing = ok(missing);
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
        let ord = OrdHarness::shared("git-status-escaped-ref");
        ok(ord_command(&ord, &["init"]));
        save(&ord, "base.txt", b"base\n", "base");
        let checkout = git(&ord, ["checkout", "-q", "-b", "feature-é"]);
        assert!(checkout.status.success(), "{checkout:?}");

        let status = ok(ord_command(&ord, &["status"]));
        let text = stdout(&status);
        assert!(text.contains("  branch: feature-é\n"), "{text}");
        assert!(!text.contains("\\xc3\\xa9"), "{text}");

        let bidi = git(&ord, ["checkout", "-q", "-b", "feature-\u{202e}spoof"]);
        assert!(bidi.status.success(), "{bidi:?}");
        let status = ok(ord_command(&ord, &["status"]));
        let text = stdout(&status);
        assert!(
            text.contains("  branch: feature-\\xe2\\x80\\xaespoof\n"),
            "{text}"
        );
        assert!(!text.contains('\u{202e}'), "{text}");
    }

    #[test]
    fn status_shows_a_pending_index_update() {
        let ord = OrdHarness::shared("git-status-pending-index");
        ok(ord_command(&ord, &["init"]));
        save(&ord, "note.txt", b"first\n", "first");
        let lock = ord.work().join(".git/index.lock");
        fs::write(&lock, b"held by another Git process\n").unwrap();
        fs::write(ord.work().join("note.txt"), b"second\n").unwrap();
        let mut save_cmd = ord_command(&ord, &["save", "-m", "second"]);
        save_cmd.env(pqvcs_cli::git::sync::INDEX_RETRY_DELAY_ENV, "0");
        let saved = ok(save_cmd);
        assert!(
            stderr(&saved).contains("Git index update is pending"),
            "{saved:?}"
        );

        let mut status_cmd = ord_command(&ord, &["status"]);
        status_cmd.env(pqvcs_cli::git::sync::INDEX_RETRY_DELAY_ENV, "0");
        let status = ok(status_cmd);
        let text = stdout(&status);
        assert!(
            text.contains(
                "  index update: pending; it will retry at the start of the next command\n"
            ),
            "{text}"
        );
        fs::remove_file(&lock).unwrap();
        ok(ord_command(&ord, &["git", "sync"]));
    }

    #[test]
    fn status_lists_git_sparse_checkout_paths_without_deleting_them() {
        let ord = OrdHarness::shared("git-status-sparse-paths");
        ok(ord_command(&ord, &["init"]));
        save(&ord, "keep.txt", b"keep\n", "keep");
        save(&ord, "outside.txt", b"outside\n", "outside");

        fs::write(ord.work().join(".git/info/sparse-checkout"), b"keep.txt\n").unwrap();
        let mark = git(&ord, ["update-index", "--skip-worktree", "outside.txt"]);
        assert!(mark.status.success(), "{mark:?}");
        fs::remove_file(ord.work().join("outside.txt")).unwrap();

        let status = ok(ord_command(&ord, &["status"]));
        let text = stdout(&status);
        assert!(
            text.contains("  outside Git's sparse checkout:\n"),
            "{text}"
        );
        assert!(text.contains("    outside.txt\n"), "{text}");
        assert!(!text.contains("deleted outside.txt"), "{text}");
    }

    fn make_drift(ord: &OrdHarness) {
        ok(ord_command(ord, &["init"]));
        save(ord, "base.txt", b"base\n", "base");
        fs::write(ord.work().join("ord-side.txt"), b"ord side\n").unwrap();
        let mut save = ord_command(ord, &["save", "-m", "ord side"]);
        save.env("ORD_GIT", ord.dir().join("missing-git"));
        ok(save);
        fs::write(ord.work().join("git-side.txt"), b"git side\n").unwrap();
        let add = git(ord, ["add", "git-side.txt"]);
        assert!(add.status.success(), "{add:?}");
        let commit = git(ord, ["commit", "-q", "-m", "losing git commit"]);
        assert!(commit.status.success(), "{commit:?}");
        ok(ord_command(ord, &["git", "sync"]));
    }

    #[test]
    fn status_and_log_ops_show_parked_branches_and_sync_ref_changes() {
        let ord = OrdHarness::shared("git-status-parked-log-ops");
        make_drift(&ord);
        let prefix = git_prefix(&ord, "refs/ord/parked/main/1");

        let status = ok(ord_command(&ord, &["status"]));
        let text = stdout(&status);
        assert!(
            text.contains(&format!(
                "  parked branch parked:main:1: refs/ord/parked/main/1 {prefix}\n"
            )),
            "{text}"
        );

        let ops = ok(ord_command(&ord, &["log", "--ops"]));
        let text = stdout(&ops);
        assert!(text.contains("git import"), "{text}");
        assert!(text.contains("imported 1 commit"), "{text}");
        assert!(text.contains("git export"), "{text}");
        assert!(text.contains("refs/heads/main"), "{text}");
        assert!(text.contains("refs/ord/parked/main/1"), "{text}");
    }

    #[test]
    fn log_and_who_show_git_ids_and_unverified_git_identities_escaped() {
        let ord = OrdHarness::shared("git-log-unverified");
        ok(ord_command(&ord, &["init"]));
        save(&ord, "base.txt", b"base\n", "base");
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
        ok(ord_command(&ord, &["git", "sync"]));

        for args in [&["log"][..], &["who", "seen.txt"][..]] {
            let out = ok(ord_command(&ord, args));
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

        let ops = ok(ord_command(&ord, &["log", "--ops"]));
        let text = stdout(&ops);
        assert!(text.contains("git import"), "{text}");
        assert!(text.contains("imported 1 commit"), "{text}");
        assert!(text.contains("refs/heads/main"), "{text}");
    }

    #[test]
    fn log_matches_non_ascii_git_author_and_description() {
        let ord = OrdHarness::shared("git-log-utf8-author");
        ok(ord_command(&ord, &["init"]));
        save(&ord, "base.txt", b"base\n", "base");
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
        ok(ord_command(&ord, &["git", "sync"]));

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
            let out = ok(ord_command(&ord, args));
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
        let mut cmd = ord_command(&ord, &["init", "--git"]);
        cmd.env("ORD_GIT", &wrapper);
        ok(cmd);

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
        let init_reftable = git(&ord, ["init", "-q", "--ref-format=reftable"]);
        if !init_reftable.status.success() {
            // Git older than 2.45 does not support reftable; skip cleanly.
            return;
        }
        assert!(git(&ord, ["config", "user.name", "Test"]).status.success());
        assert!(git(&ord, ["config", "user.email", "test@ord.invalid"])
            .status
            .success());
        fs::write(ord.work().join("a.txt"), b"hello\n").unwrap();
        assert!(git(&ord, ["add", "a.txt"]).status.success());
        assert!(git(&ord, ["commit", "-q", "-m", "initial"])
            .status
            .success());

        ok(ord_command(&ord, &["init", "--git"]));

        let log_path = ord.dir().join("status-reftable-spawns.log");
        let wrapper = make_counting_git_wrapper(ord.dir(), &log_path);

        // Warm config-cache with wrapper path once.
        let mut warm = ord_command(&ord, &["status"]);
        warm.env("ORD_GIT", &wrapper);
        ok(warm);
        fs::write(&log_path, b"").unwrap();

        // Clean warm status on Reftable must spawn at most 2 Git processes.
        let mut status = ord_command(&ord, &["status"]);
        status.env("ORD_GIT", &wrapper);
        ok(status);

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
}
