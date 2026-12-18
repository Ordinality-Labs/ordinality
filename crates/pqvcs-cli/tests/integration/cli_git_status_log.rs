//! CLI examples for Git-aware status, log and who output.

mod tests {
    use std::fs;
    use std::process::{Command, Output};

    use crate::cli_git_colocate::{git_ok, ok, sor_command};
    use crate::common::Sor;
    use crate::git_common::{git, init_git, isolate_git};

    fn stdout(out: &Output) -> String {
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn stderr(out: &Output) -> String {
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    fn save(sor: &Sor, path: &str, bytes: &[u8], message: &str) {
        fs::write(sor.work().join(path), bytes).unwrap();
        ok(sor_command(sor, &["save", "-m", message]));
    }

    fn git_prefix(sor: &Sor, rev: &str) -> String {
        let id = git_ok(sor, &["rev-parse", rev]);
        let id = String::from_utf8(id).unwrap();
        id.trim().chars().take(12).collect()
    }

    #[test]
    fn status_labels_a_crlf_only_change_git_sees_as_unchanged() {
        let sor = Sor::new("git-status-crlf-only");
        init_git(&sor, "true");
        ok(sor_command(&sor, &["init"]));
        save(&sor, "a.txt", b"one\ntwo\n", "LF bytes");
        fs::write(sor.work().join("a.txt"), b"one\r\ntwo\r\n").unwrap();

        let out = ok(sor_command(&sor, &["status"]));
        let text = stdout(&out);
        assert!(
            text.contains("  modified a.txt (line endings only (Git sees no change))\n"),
            "{text}"
        );
        let diff = git(&sor, ["diff", "--quiet"]);
        assert!(
            diff.status.success(),
            "Git's clean conversion removes the CRLF-only difference: {diff:?}"
        );
    }

    #[test]
    fn status_shows_branch_detached_head_and_a_bridge_off_reason() {
        let sor = Sor::new("git-status-head-state");
        ok(sor_command(&sor, &["init"]));
        save(&sor, "base.txt", b"base\n", "base");
        let prefix = git_prefix(&sor, "HEAD");

        let attached = ok(sor_command(&sor, &["status"]));
        let text = stdout(&attached);
        assert!(text.contains("  branch: main\n"), "{text}");
        assert!(text.contains(&format!("  HEAD: {prefix}\n")), "{text}");

        let detach = git(&sor, ["checkout", "-q", "--detach", "HEAD"]);
        assert!(detach.status.success(), "{detach:?}");
        let detached = ok(sor_command(&sor, &["status"]));
        let text = stdout(&detached);
        assert!(
            text.contains(&format!("  detached HEAD: {prefix}\n")),
            "{text}"
        );

        let mut missing = sor_command(&sor, &["status"]);
        missing.env("ORD_GIT", sor.dir().join("missing-git"));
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
        let sor = Sor::new("git-status-escaped-ref");
        ok(sor_command(&sor, &["init"]));
        save(&sor, "base.txt", b"base\n", "base");
        let checkout = git(&sor, ["checkout", "-q", "-b", "feature-é"]);
        assert!(checkout.status.success(), "{checkout:?}");

        let status = ok(sor_command(&sor, &["status"]));
        let text = stdout(&status);
        assert!(text.contains("  branch: feature-\\xc3\\xa9\n"), "{text}");
        assert!(!text.contains('é'), "{text}");
    }

    #[test]
    fn status_shows_a_pending_index_update() {
        let sor = Sor::new("git-status-pending-index");
        ok(sor_command(&sor, &["init"]));
        save(&sor, "note.txt", b"first\n", "first");
        let lock = sor.work().join(".git/index.lock");
        fs::write(&lock, b"held by another Git process\n").unwrap();
        fs::write(sor.work().join("note.txt"), b"second\n").unwrap();
        let mut save_cmd = sor_command(&sor, &["save", "-m", "second"]);
        save_cmd.env(pqvcs_cli::git::sync::INDEX_RETRY_DELAY_ENV, "0");
        let saved = ok(save_cmd);
        assert!(
            stderr(&saved).contains("Git index update is pending"),
            "{saved:?}"
        );

        let mut status_cmd = sor_command(&sor, &["status"]);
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
        ok(sor_command(&sor, &["git", "sync"]));
    }

    #[test]
    fn status_lists_git_sparse_checkout_paths_without_deleting_them() {
        let sor = Sor::new("git-status-sparse-paths");
        ok(sor_command(&sor, &["init"]));
        save(&sor, "keep.txt", b"keep\n", "keep");
        save(&sor, "outside.txt", b"outside\n", "outside");

        fs::write(sor.work().join(".git/info/sparse-checkout"), b"keep.txt\n").unwrap();
        let mark = git(&sor, ["update-index", "--skip-worktree", "outside.txt"]);
        assert!(mark.status.success(), "{mark:?}");
        fs::remove_file(sor.work().join("outside.txt")).unwrap();

        let status = ok(sor_command(&sor, &["status"]));
        let text = stdout(&status);
        assert!(
            text.contains("  outside Git's sparse checkout:\n"),
            "{text}"
        );
        assert!(text.contains("    outside.txt\n"), "{text}");
        assert!(!text.contains("deleted outside.txt"), "{text}");
    }

    fn make_drift(sor: &Sor) {
        ok(sor_command(sor, &["init"]));
        save(sor, "base.txt", b"base\n", "base");
        fs::write(sor.work().join("sor-side.txt"), b"ord side\n").unwrap();
        let mut save = sor_command(sor, &["save", "-m", "ord side"]);
        save.env("ORD_GIT", sor.dir().join("missing-git"));
        ok(save);
        fs::write(sor.work().join("git-side.txt"), b"git side\n").unwrap();
        let add = git(sor, ["add", "git-side.txt"]);
        assert!(add.status.success(), "{add:?}");
        let commit = git(sor, ["commit", "-q", "-m", "losing git commit"]);
        assert!(commit.status.success(), "{commit:?}");
        ok(sor_command(sor, &["git", "sync"]));
    }

    #[test]
    fn status_and_log_ops_show_parked_branches_and_sync_ref_changes() {
        let sor = Sor::new("git-status-parked-log-ops");
        make_drift(&sor);
        let prefix = git_prefix(&sor, "refs/sor/parked/main/1");

        let status = ok(sor_command(&sor, &["status"]));
        let text = stdout(&status);
        assert!(
            text.contains("  parked branch parked:main:1 (")
                && text.contains("): losing git commit\n"),
            "{text}"
        );
        assert!(
            text.contains(&format!("    git ref: refs/sor/parked/main/1 {prefix}\n")),
            "{text}"
        );
        assert!(
            text.contains("    next: ord restore --from parked:main:1 | ord git parked show parked:main:1 | ord git parked drop parked:main:1\n"),
            "{text}"
        );

        let ops = ok(sor_command(&sor, &["log", "--ops"]));
        let text = stdout(&ops);
        assert!(text.contains("git import"), "{text}");
        assert!(text.contains("imported 1 commit"), "{text}");
        assert!(text.contains("git export"), "{text}");
        assert!(text.contains("refs/heads/main"), "{text}");
        assert!(text.contains("refs/sor/parked/main/1"), "{text}");
    }

    #[test]
    fn log_and_who_show_git_ids_and_unverified_git_identities_escaped() {
        let sor = Sor::new("git-log-unverified");
        ok(sor_command(&sor, &["init"]));
        save(&sor, "base.txt", b"base\n", "base");
        fs::write(sor.work().join("seen.txt"), b"seen in git\n").unwrap();
        let add = git(&sor, ["add", "seen.txt"]);
        assert!(add.status.success(), "{add:?}");
        let message = "imported \u{1b}[31mmessage";
        let mut commit = Command::new("git");
        commit
            .current_dir(sor.work())
            .args(["commit", "-q", "-m", message]);
        isolate_git(&mut commit, &sor);
        commit
            .env("GIT_AUTHOR_NAME", "Bad \u{1b}Name")
            .env("GIT_COMMITTER_NAME", "C\u{1b}D");
        let commit = commit.output().unwrap();
        assert!(commit.status.success(), "{commit:?}");
        let prefix = git_prefix(&sor, "HEAD");
        ok(sor_command(&sor, &["git", "sync"]));

        for args in [&["log"][..], &["who", "seen.txt"][..]] {
            let out = ok(sor_command(&sor, args));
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

        let ops = ok(sor_command(&sor, &["log", "--ops"]));
        let text = stdout(&ops);
        assert!(text.contains("git import"), "{text}");
        assert!(text.contains("imported 1 commit"), "{text}");
        assert!(text.contains("refs/heads/main"), "{text}");
    }

    #[test]
    fn parked_workflow_list_show_restore_drop_undo_verify_and_monotonic_numbering() {
        let sor = Sor::new("git-parked-workflow");
        make_drift(&sor);
        let git_commit =
            std::str::from_utf8(&git_ok(&sor, &["rev-parse", "refs/sor/parked/main/1"]))
                .unwrap()
                .trim()
                .to_owned();

        // 1. `ord git parked list` (text and JSON)
        let list = ok(sor_command(&sor, &["git", "parked", "list"]));
        let list_text = stdout(&list);
        assert!(list_text.contains("parked:main:1\n"), "{list_text}");
        assert!(
            list_text.contains("  git ref: refs/sor/parked/main/1\n"),
            "{list_text}"
        );
        assert!(
            list_text.contains("  subject: losing git commit\n"),
            "{list_text}"
        );

        let list_json = ok(sor_command(&sor, &["git", "parked", "list", "--json"]));
        let json_text = stdout(&list_json);
        assert!(
            json_text.contains("\"schema\":\"ordinality.cli.v1\""),
            "{json_text}"
        );
        assert!(
            json_text.contains("\"command\":\"git parked list\""),
            "{json_text}"
        );
        assert!(json_text.contains("\"ok\":true"), "{json_text}");
        assert!(
            json_text.contains("\"branch\":\"parked:main:1\""),
            "{json_text}"
        );
        assert!(
            json_text.contains("\"git_ref\":\"refs/sor/parked/main/1\""),
            "{json_text}"
        );
        assert!(
            json_text.contains(&format!("\"git_commit\":\"{git_commit}\"")),
            "{json_text}"
        );
        assert!(
            json_text.contains("\"subject\":\"losing git commit\""),
            "{json_text}"
        );

        // 2. `ord git parked show` displays full metadata and changed paths
        let show = ok(sor_command(
            &sor,
            &["git", "parked", "show", "parked:main:1"],
        ));
        let show_text = stdout(&show);
        assert!(
            show_text.contains("parked branch: parked:main:1\n"),
            "{show_text}"
        );
        assert!(show_text.contains("change: "), "{show_text}");
        assert!(show_text.contains("revision: "), "{show_text}");
        assert!(
            show_text.contains("git ref: refs/sor/parked/main/1\n"),
            "{show_text}"
        );
        assert!(
            show_text.contains(&format!("git commit: {git_commit}\n")),
            "{show_text}"
        );
        assert!(
            show_text.contains("subject: losing git commit\n"),
            "{show_text}"
        );
        assert!(show_text.contains("  added git-side.txt\n"), "{show_text}");

        // 3. Reject non-parked branch names in show and drop
        for sub in ["show", "drop"] {
            let bad = sor_command(&sor, &["git", "parked", sub, "main"])
                .output()
                .unwrap();
            assert!(!bad.status.success(), "{sub} main should fail");
            let err = stderr(&bad);
            assert!(err.contains("not a parked branch: main"), "{err}");
        }

        // 4. `ord restore --from parked:main:1` restores parked files
        fs::remove_file(sor.work().join("git-side.txt")).unwrap();
        assert!(!sor.work().join("git-side.txt").exists());
        ok(sor_command(
            &sor,
            &["restore", "--from", "parked:main:1", "git-side.txt"],
        ));
        assert_eq!(
            fs::read(sor.work().join("git-side.txt")).unwrap(),
            b"git side\n"
        );
        save(&sor, "git-side.txt", b"git side\n", "recovered parked work");

        // 5. `ord git parked drop parked:main:1` removes from view & deletes Git ref
        let drop_out = ok(sor_command(
            &sor,
            &["git", "parked", "drop", "parked:main:1"],
        ));
        assert!(
            stdout(&drop_out).contains("dropped parked branch parked:main:1"),
            "{}",
            stdout(&drop_out)
        );
        let status_after_drop = stdout(&ok(sor_command(&sor, &["status"])));
        assert!(
            !status_after_drop.contains("parked:main:1"),
            "{status_after_drop}"
        );
        let list_after_drop = stdout(&ok(sor_command(&sor, &["git", "parked", "list"])));
        assert_eq!(list_after_drop, "no parked branches\n");
        let ref_check = git(&sor, ["rev-parse", "--verify", "refs/sor/parked/main/1"]);
        assert!(
            !ref_check.status.success(),
            "refs/sor/parked/main/1 should be deleted after drop"
        );
        let ops_after_drop = stdout(&ok(sor_command(&sor, &["log", "--ops"])));
        assert!(ops_after_drop.contains("parked drop"), "{ops_after_drop}");

        // 6. `ord verify` succeeds offline with PARKED_DROP in the log
        ok(sor_command(&sor, &["verify"]));

        // 7. `ord undo` restores parked:main:1 in status and re-exports refs/sor/parked/main/1
        ok(sor_command(&sor, &["undo"]));
        let status_after_undo = stdout(&ok(sor_command(&sor, &["status"])));
        assert!(
            status_after_undo.contains("parked branch parked:main:1 ("),
            "{status_after_undo}"
        );
        let restored_commit =
            std::str::from_utf8(&git_ok(&sor, &["rev-parse", "refs/sor/parked/main/1"]))
                .unwrap()
                .trim()
                .to_owned();
        assert_eq!(restored_commit, git_commit);
        ok(sor_command(&sor, &["verify"]));

        // 8. Dropping again and triggering another drift allocates parked:main:2 (monotonic)
        ok(sor_command(
            &sor,
            &["git", "parked", "drop", "parked:main:1"],
        ));
        fs::write(sor.work().join("sor-side-2.txt"), b"ord side 2\n").unwrap();
        let mut save2 = sor_command(&sor, &["save", "-m", "ord side 2"]);
        save2.env("ORD_GIT", sor.dir().join("missing-git"));
        ok(save2);
        fs::write(sor.work().join("git-side-2.txt"), b"git side 2\n").unwrap();
        let add2 = git(&sor, ["add", "git-side-2.txt"]);
        assert!(add2.status.success(), "{add2:?}");
        let commit2 = git(&sor, ["commit", "-q", "-m", "second losing git commit"]);
        assert!(commit2.status.success(), "{commit2:?}");
        ok(sor_command(&sor, &["git", "sync"]));

        let list2 = stdout(&ok(sor_command(&sor, &["git", "parked", "list"])));
        assert!(list2.contains("parked:main:2\n"), "{list2}");
        assert!(!list2.contains("parked:main:1\n"), "{list2}");
        assert!(
            git(&sor, ["rev-parse", "--verify", "refs/sor/parked/main/2"])
                .status
                .success()
        );
        assert!(
            !git(&sor, ["rev-parse", "--verify", "refs/sor/parked/main/1"])
                .status
                .success()
        );
    }

    #[test]
    fn parked_list_and_show_are_read_only_without_git_and_reject_unknown_parked() {
        let sor = Sor::new("git-parked-readonly");
        make_drift(&sor);

        // `list` and `show` must succeed even when Git is unavailable and must not append ops.
        let ops_before = stdout(&ok(sor_command(&sor, &["log", "--ops"])));
        let mut list = sor_command(&sor, &["git", "parked", "list", "--json"]);
        list.env("ORD_GIT", sor.dir().join("missing-git"));
        let list_out = ok(list);
        assert!(
            stdout(&list_out).contains("\"branch\":\"parked:main:1\""),
            "{}",
            stdout(&list_out)
        );

        let mut show = sor_command(&sor, &["git", "parked", "show", "parked:main:1"]);
        show.env("ORD_GIT", sor.dir().join("missing-git"));
        let show_out = ok(show);
        assert!(
            stdout(&show_out).contains("parked branch: parked:main:1\n"),
            "{}",
            stdout(&show_out)
        );

        let ops_after = stdout(&ok(sor_command(&sor, &["log", "--ops"])));
        assert_eq!(ops_before, ops_after);

        // Unknown parked branch errors clearly in both show and drop.
        for sub in ["show", "drop"] {
            let missing = sor_command(&sor, &["git", "parked", sub, "parked:main:99"])
                .output()
                .unwrap();
            assert!(
                !missing.status.success(),
                "{sub} unknown parked should fail"
            );
            let err = stderr(&missing);
            assert!(
                err.contains("unknown parked branch: parked:main:99"),
                "{err}"
            );
        }

        // Empty list --json returns an empty array.
        ok(sor_command(
            &sor,
            &["git", "parked", "drop", "parked:main:1"],
        ));
        let empty_json = stdout(&ok(sor_command(&sor, &["git", "parked", "list", "--json"])));
        assert!(empty_json.contains("\"parked\":[]"), "{empty_json}");
    }
}
