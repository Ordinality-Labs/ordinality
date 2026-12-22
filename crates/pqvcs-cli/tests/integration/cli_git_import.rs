//! CLI examples for Git import, drift reporting and save branch selection.

mod tests {
    use std::fs;
    use std::process::Output;

    use pqvcs_cli::ops::OpIndex;
    use pqvcs_cli::repo::{LockMode, Repo};
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::git::{GitCommitRecord, GitSyncRecord, Origin};
    use pqvcs_kernel::store::ObjectStore;

    use crate::cli_git_colocate::{git_ok, git_sync_ids, ok, sor_command};
    use crate::common::Sor;
    use crate::git_common::git;

    fn stdout(out: &Output) -> String {
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn stderr(out: &Output) -> String {
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    fn save(sor: &Sor, path: &str, text: &str, message: &str) {
        fs::write(sor.work().join(path), text).unwrap();
        ok(sor_command(sor, &["save", "-m", message]));
    }

    fn make_drift(sor: &Sor, git_message: &str) -> Output {
        ok(sor_command(sor, &["init"]));
        save(sor, "base.txt", "base\n", "base");

        fs::write(sor.work().join("sor-side.txt"), "ord side\n").unwrap();
        let mut save = sor_command(sor, &["save", "-m", "ord side"]);
        save.env("ORD_GIT", sor.dir().join("missing-git"));
        let saved = ok(save);
        assert!(stderr(&saved).contains("git not found"), "{saved:?}");

        fs::write(sor.work().join("git-side.txt"), "git side\n").unwrap();
        let add = git(sor, ["add", "git-side.txt"]);
        assert!(add.status.success(), "{add:?}");
        let commit = git(sor, ["commit", "-q", "-m", git_message]);
        assert!(commit.status.success(), "{commit:?}");

        ok(sor_command(sor, &["git", "sync"]))
    }

    #[test]
    fn sor_alias_paths_import_as_foreign_entries_with_warnings() {
        let sor = Sor::new("git-import-sor-aliases");
        ok(sor_command(&sor, &["init"]));
        fs::write(sor.work().join("payload.tmp"), b"reserved path payload\n").unwrap();
        let blob = git_ok(&sor, &["hash-object", "-w", "payload.tmp"]);
        let blob = std::str::from_utf8(&blob).unwrap().trim().to_owned();
        fs::remove_file(sor.work().join("payload.tmp")).unwrap();
        for path in [".sor/oplog", "sor~1/x"] {
            let cacheinfo = format!("100644,{blob},{path}");
            let out = git(
                &sor,
                ["update-index", "--add", "--cacheinfo", cacheinfo.as_str()],
            );
            assert!(out.status.success(), "{out:?}");
        }
        let commit = git(&sor, ["commit", "-q", "-m", "reserved paths"]);
        assert!(commit.status.success(), "{commit:?}");
        let commit_id = git_ok(&sor, &["rev-parse", "HEAD"]);
        let commit_id = std::str::from_utf8(&commit_id).unwrap().trim().to_owned();

        let out = ok(sor_command(&sor, &["git", "sync"]));
        let err = stderr(&out);
        assert!(
            err.contains(&format!(
                "imported commit {commit_id} leaves Git path .sor inside .sor as a foreign entry"
            )),
            "{err}"
        );
        assert!(
            err.contains(&format!(
                "imported commit {commit_id} leaves Git path sor~1 inside .sor as a foreign entry"
            )),
            "{err}"
        );

        let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
        let (index, _) = OpIndex::open_read_only(&repo).unwrap();
        let sync_ids = git_sync_ids(&index);
        let sync =
            GitSyncRecord::decode(&repo.store().get(sync_ids.last().unwrap()).unwrap()).unwrap();
        assert_eq!(sync.commits.len(), 1);
        let record =
            GitCommitRecord::decode(&repo.store().get(sync.commits.first().unwrap()).unwrap())
                .unwrap();
        assert_eq!(record.origin, Origin::Observed);
        let paths: Vec<&[u8]> = record
            .foreign_entries()
            .iter()
            .map(|entry| entry.path.as_slice())
            .collect();
        assert_eq!(paths, [b".sor".as_slice(), b"sor~1".as_slice()]);
    }

    #[test]
    fn parked_commit_report_names_branch_ref_message_and_both_recovery_commands() {
        let sor = Sor::new("git-import-parked-report");
        let message = "git side \u{1b}[31mfirst\nsecond line";
        let out = make_drift(&sor, message);
        let err = stderr(&out);
        let line = err
            .lines()
            .find(|line| line.starts_with("parked "))
            .unwrap_or_else(|| panic!("no parked report: {err}"));
        assert!(
            line.starts_with(
                "parked parked:main:1 (git ref refs/sor/parked/main/1): git side \\x1b[31mfirst; get it back with 'ord restore --from "
            ),
            "{line}"
        );
        assert!(
            line.contains("' or 'git cherry-pick refs/sor/parked/main/1'"),
            "{line}"
        );
        assert!(!line.contains(['\u{1b}', '\n']), "{line}");

        let parked = git_ok(&sor, &["rev-parse", "refs/sor/parked/main/1"]);
        let parked = std::str::from_utf8(&parked).unwrap().trim().to_owned();
        let subject = git_ok(&sor, &["show", "-s", "--format=%B", &parked]);
        let shown = format!("{message}\n\n");
        assert_eq!(subject, shown.as_bytes());
        let main = git_ok(&sor, &["show", "refs/heads/main:sor-side.txt"]);
        assert_eq!(main, b"ord side\n");
    }

    #[test]
    fn save_moves_the_feature_branch_head_is_attached_to() {
        let sor = Sor::new("git-save-feature-branch");
        ok(sor_command(&sor, &["init"]));
        save(&sor, "base.txt", "base\n", "base");
        let checkout = git(&sor, ["checkout", "-q", "-b", "feature"]);
        assert!(checkout.status.success(), "{checkout:?}");
        ok(sor_command(&sor, &["git", "sync"]));
        let main_before = git_ok(&sor, &["rev-parse", "refs/heads/main"]);
        let feature_before = git_ok(&sor, &["rev-parse", "refs/heads/feature"]);

        save(&sor, "feature.txt", "feature work\n", "feature work");

        let main_after = git_ok(&sor, &["rev-parse", "refs/heads/main"]);
        let feature_after = git_ok(&sor, &["rev-parse", "refs/heads/feature"]);
        assert_eq!(main_after, main_before);
        assert_ne!(feature_after, feature_before);
        assert_eq!(
            git_ok(&sor, &["show", "refs/heads/feature:feature.txt"]),
            b"feature work\n"
        );
        let missing = git(&sor, ["cat-file", "-e", "refs/heads/main:feature.txt"]);
        assert!(!missing.status.success(), "main moved to the feature save");
    }

    #[test]
    fn save_with_detached_head_keeps_the_main_branch_rule() {
        let sor = Sor::new("git-save-detached-head");
        ok(sor_command(&sor, &["init"]));
        save(&sor, "base.txt", "base\n", "base");
        let detach = git(&sor, ["checkout", "-q", "--detach", "HEAD"]);
        assert!(detach.status.success(), "{detach:?}");
        assert!(
            !git(&sor, ["symbolic-ref", "-q", "HEAD"]).status.success(),
            "HEAD should be detached before ord save"
        );
        let main_before = git_ok(&sor, &["rev-parse", "refs/heads/main"]);

        save(&sor, "detached.txt", "detached work\n", "detached work");

        let main_after = git_ok(&sor, &["rev-parse", "refs/heads/main"]);
        assert_eq!(main_after, main_before);
        assert!(
            !git(&sor, ["symbolic-ref", "-q", "HEAD"]).status.success(),
            "HEAD should remain detached after detached ord save"
        );
        let missing = git(&sor, ["cat-file", "-e", "refs/heads/main:detached.txt"]);
        assert!(
            !missing.status.success(),
            "main should not advance on a detached colocated save"
        );
        let log = ok(sor_command(&sor, &["log"]));
        assert!(
            stdout(&log).contains("detached work"),
            "detached save should still be recorded in Ordinality: {}",
            stdout(&log)
        );
    }

    fn start_conflicting_interactive_rebase(sor: &Sor) {
        ok(sor_command(sor, &["init"]));
        save(sor, "conflict.txt", "base\n", "base");

        let checkout = git(sor, ["checkout", "-q", "-b", "topic"]);
        assert!(checkout.status.success(), "{checkout:?}");
        fs::write(sor.work().join("conflict.txt"), "topic\n").unwrap();
        let add = git(sor, ["add", "conflict.txt"]);
        assert!(add.status.success(), "{add:?}");
        let commit = git(sor, ["commit", "-q", "-m", "topic edit"]);
        assert!(commit.status.success(), "{commit:?}");
        let checkout = git(sor, ["checkout", "-q", "main"]);
        assert!(checkout.status.success(), "{checkout:?}");
        fs::write(sor.work().join("conflict.txt"), "main\n").unwrap();
        let add = git(sor, ["add", "conflict.txt"]);
        assert!(add.status.success(), "{add:?}");
        let commit = git(sor, ["commit", "-q", "-m", "main edit"]);
        assert!(commit.status.success(), "{commit:?}");
        ok(sor_command(sor, &["git", "sync"]));
        let checkout = git(sor, ["checkout", "-q", "topic"]);
        assert!(checkout.status.success(), "{checkout:?}");
        let rebase = git(sor, ["-c", "sequence.editor=true", "rebase", "-i", "main"]);
        assert!(!rebase.status.success(), "rebase should stop: {rebase:?}");
        assert!(sor.work().join(".git/rebase-merge").is_dir());
    }

    #[test]
    fn save_during_rebase_leaves_head_and_index_and_undo_refuses_without_force() {
        let sor = Sor::new("git-rebase-in-progress");
        start_conflicting_interactive_rebase(&sor);

        let head_before = fs::read(sor.work().join(".git/HEAD")).unwrap();
        let index_before = fs::read(sor.work().join(".git/index")).unwrap();
        let main_before = git_ok(&sor, &["rev-parse", "refs/heads/main"]);
        let topic_before = git_ok(&sor, &["rev-parse", "refs/heads/topic"]);
        fs::write(sor.work().join("during.txt"), "during rebase\n").unwrap();
        ok(sor_command(&sor, &["save", "-m", "during rebase"]));
        assert_eq!(fs::read(sor.work().join(".git/HEAD")).unwrap(), head_before);
        assert_eq!(
            fs::read(sor.work().join(".git/index")).unwrap(),
            index_before
        );
        assert_eq!(git_ok(&sor, &["rev-parse", "refs/heads/main"]), main_before);
        assert_eq!(
            git_ok(&sor, &["rev-parse", "refs/heads/topic"]),
            topic_before
        );

        let status = ok(sor_command(&sor, &["status"]));
        assert!(
            stdout(&status).contains("  git rebase in progress\n"),
            "{}",
            stdout(&status)
        );
        let undo = sor_command(&sor, &["undo"]).output().unwrap();
        assert_eq!(undo.status.code(), Some(1), "{undo:?}");
        let err = stderr(&undo);
        assert!(err.contains("Git rebase is in progress"), "{err}");
        assert!(err.contains("finish or abort it in Git"), "{err}");
        assert!(err.contains("--force"), "{err}");

        let abort = git(&sor, ["rebase", "--abort"]);
        assert!(abort.status.success(), "{abort:?}");
        ok(sor_command(&sor, &["git", "sync"]));
        assert_eq!(git_ok(&sor, &["rev-parse", "refs/heads/main"]), main_before);
        assert_eq!(
            git_ok(&sor, &["rev-parse", "refs/heads/topic"]),
            topic_before
        );
    }

    #[test]
    fn save_during_rebase_then_continue_and_git_sync_reconciles() {
        let sor = Sor::new("git-rebase-continue-sync");
        start_conflicting_interactive_rebase(&sor);

        let main_before = git_ok(&sor, &["rev-parse", "refs/heads/main"]);
        let topic_before = git_ok(&sor, &["rev-parse", "refs/heads/topic"]);
        fs::write(sor.work().join("during.txt"), "during rebase\n").unwrap();
        ok(sor_command(&sor, &["save", "-m", "during rebase"]));
        assert_eq!(git_ok(&sor, &["rev-parse", "refs/heads/main"]), main_before);
        assert_eq!(
            git_ok(&sor, &["rev-parse", "refs/heads/topic"]),
            topic_before
        );

        fs::write(sor.work().join("conflict.txt"), "resolved\n").unwrap();
        let add = git(&sor, ["add", "conflict.txt"]);
        assert!(add.status.success(), "{add:?}");
        let cont = git(&sor, ["-c", "core.editor=true", "rebase", "--continue"]);
        assert!(cont.status.success(), "{cont:?}");

        ok(sor_command(&sor, &["git", "sync"]));
        assert_eq!(git_ok(&sor, &["rev-parse", "refs/heads/main"]), main_before);
        assert_ne!(
            git_ok(&sor, &["rev-parse", "refs/heads/topic"]),
            topic_before
        );
    }
}
