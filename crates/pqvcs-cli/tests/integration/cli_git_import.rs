//! CLI examples for Git import, drift reporting and save branch selection.

mod tests {
    use std::fs;
    use std::process::Output;
    use std::sync::OnceLock;

    use pqvcs_cli::ops::OpIndex;
    use pqvcs_cli::repo::{LockMode, Repo};
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::git::{GitCommitRecord, GitSyncRecord, Origin};
    use pqvcs_kernel::store::ObjectStore;

    use crate::cli_git_colocate::{git_ok, git_sync_ids};
    use pqvcs_cli_test_support::git::{
        colocated_repo, colocated_with_save_repo, git, init_git, ok_ord_in_process,
        run_ord_in_process_with_env, RepoTemplate,
    };
    use pqvcs_cli_test_support::{shared_keys, stderr, stdout, OrdHarness};

    fn save(ord: &OrdHarness, path: &str, text: &str, message: &str) {
        fs::write(ord.work().join(path), text).unwrap();
        pqvcs_cli_test_support::git::ok_ord_in_process(ord, &["save", "-m", message]);
    }

    fn make_drift(ord: &OrdHarness, git_message: &str) -> Output {
        fs::write(ord.work().join("ord-side.txt"), "ord side\n").unwrap();
        let missing_git = ord.dir().join("missing-git");
        let saved = run_ord_in_process_with_env(
            ord,
            &ord.work(),
            ["save", "-m", "ord side"],
            &[("ORD_GIT", Some(missing_git.as_os_str()))],
        );
        assert!(saved.status.success(), "{saved:?}");
        assert!(stderr(&saved).contains("git not found"), "{saved:?}");

        fs::write(ord.work().join("git-side.txt"), "git side\n").unwrap();
        let add = git(ord, ["add", "git-side.txt"]);
        assert!(add.status.success(), "{add:?}");
        let commit = git(ord, ["commit", "-q", "-m", git_message]);
        assert!(commit.status.success(), "{commit:?}");

        ok_ord_in_process(ord, &["git", "sync"])
    }

    #[test]
    fn ord_alias_paths_import_as_foreign_entries_with_warnings() {
        let ord = colocated_repo("git-import-ord-aliases");
        fs::write(ord.work().join("payload.tmp"), b"reserved path payload\n").unwrap();
        let blob = git_ok(&ord, &["hash-object", "-w", "payload.tmp"]);
        let blob = std::str::from_utf8(&blob).unwrap().trim().to_owned();
        fs::remove_file(ord.work().join("payload.tmp")).unwrap();
        for path in [".ord/oplog", "ord~1/x"] {
            let cacheinfo = format!("100644,{blob},{path}");
            let out = git(
                &ord,
                ["update-index", "--add", "--cacheinfo", cacheinfo.as_str()],
            );
            assert!(out.status.success(), "{out:?}");
        }
        let commit = git(&ord, ["commit", "-q", "-m", "reserved paths"]);
        assert!(commit.status.success(), "{commit:?}");
        let commit_id = git_ok(&ord, &["rev-parse", "HEAD"]);
        let commit_id = std::str::from_utf8(&commit_id).unwrap().trim().to_owned();

        let out = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);
        let err = stderr(&out);
        assert!(
            err.contains(&format!(
                "imported commit {commit_id} leaves Git path .ord inside .ord as a foreign entry"
            )),
            "{err}"
        );
        assert!(
            err.contains(&format!(
                "imported commit {commit_id} leaves Git path ord~1 inside .ord as a foreign entry"
            )),
            "{err}"
        );

        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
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
        assert_eq!(paths, [b".ord".as_slice(), b"ord~1".as_slice()]);
    }

    #[test]
    fn parked_commit_report_names_branch_ref_message_and_both_recovery_commands() {
        let ord = colocated_with_save_repo("git-import-parked-report");
        let message = "git side \u{1b}[31mfirst\nsecond line";
        let out = make_drift(&ord, message);
        let err = stderr(&out);
        let line = err
            .lines()
            .find(|line| line.starts_with("parked "))
            .unwrap_or_else(|| panic!("no parked report: {err}"));
        assert!(
            line.starts_with(
                "parked parked:main:1 (git ref refs/ord/parked/main/1): git side \\x1b[31mfirst; get it back with 'ord cherry-pick "
            ),
            "{line}"
        );
        assert!(line.contains("', 'ord restore --from "), "{line}");
        assert!(
            line.contains("', or 'git cherry-pick refs/ord/parked/main/1'"),
            "{line}"
        );
        assert!(!line.contains(['\u{1b}', '\n']), "{line}");

        let parked = git_ok(&ord, &["rev-parse", "refs/ord/parked/main/1"]);
        let parked = std::str::from_utf8(&parked).unwrap().trim().to_owned();
        let subject = git_ok(&ord, &["show", "-s", "--format=%B", &parked]);
        let shown = format!("{message}\n\n");
        assert_eq!(subject, shown.as_bytes());
        let main = git_ok(&ord, &["show", "refs/heads/main:ord-side.txt"]);
        assert_eq!(main, b"ord side\n");
    }

    #[test]
    fn save_moves_the_feature_branch_head_is_attached_to() {
        let ord = colocated_with_save_repo("git-save-feature-branch");
        let checkout = git(&ord, ["checkout", "-q", "-b", "feature"]);
        assert!(checkout.status.success(), "{checkout:?}");
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);
        let main_before = git_ok(&ord, &["rev-parse", "refs/heads/main"]);
        let feature_before = git_ok(&ord, &["rev-parse", "refs/heads/feature"]);

        save(&ord, "feature.txt", "feature work\n", "feature work");

        let main_after = git_ok(&ord, &["rev-parse", "refs/heads/main"]);
        let feature_after = git_ok(&ord, &["rev-parse", "refs/heads/feature"]);
        assert_eq!(main_after, main_before);
        assert_ne!(feature_after, feature_before);
        assert_eq!(
            git_ok(&ord, &["show", "refs/heads/feature:feature.txt"]),
            b"feature work\n"
        );
        let missing = git(&ord, ["cat-file", "-e", "refs/heads/main:feature.txt"]);
        assert!(!missing.status.success(), "main moved to the feature save");
    }

    #[test]
    fn save_with_detached_head_keeps_the_main_branch_rule() {
        let ord = colocated_with_save_repo("git-save-detached-head");
        let detach = git(&ord, ["checkout", "-q", "--detach", "HEAD"]);
        assert!(detach.status.success(), "{detach:?}");
        assert!(
            !git(&ord, ["symbolic-ref", "-q", "HEAD"]).status.success(),
            "HEAD should be detached before ord save"
        );
        let main_before = git_ok(&ord, &["rev-parse", "refs/heads/main"]);

        save(&ord, "detached.txt", "detached work\n", "detached work");

        let main_after = git_ok(&ord, &["rev-parse", "refs/heads/main"]);
        assert_eq!(main_after, main_before);
        assert!(
            !git(&ord, ["symbolic-ref", "-q", "HEAD"]).status.success(),
            "HEAD should remain detached after detached ord save"
        );
        let missing = git(&ord, ["cat-file", "-e", "refs/heads/main:detached.txt"]);
        assert!(
            !missing.status.success(),
            "main should not advance on a detached colocated save"
        );
        let log = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["log"]);
        assert!(
            stdout(&log).contains("detached work"),
            "detached save should still be recorded in Ordinality: {}",
            stdout(&log)
        );
    }

    static CONFLICTING_REBASE: OnceLock<RepoTemplate> = OnceLock::new();

    fn conflicting_interactive_rebase(name: &str) -> OrdHarness {
        CONFLICTING_REBASE
            .get_or_init(|| {
                RepoTemplate::sharing_keys("git-rebase-template", shared_keys(), |ord| {
                    init_git(ord, "false");
                    pqvcs_cli_test_support::git::ok_ord_in_process(ord, &["init"]);
                    save(ord, "conflict.txt", "base\n", "base");

                    let checkout = git(ord, ["checkout", "-q", "-b", "topic"]);
                    assert!(checkout.status.success(), "{checkout:?}");
                    fs::write(ord.work().join("conflict.txt"), "topic\n").unwrap();
                    let add = git(ord, ["add", "conflict.txt"]);
                    assert!(add.status.success(), "{add:?}");
                    let commit = git(ord, ["commit", "-q", "-m", "topic edit"]);
                    assert!(commit.status.success(), "{commit:?}");
                    let checkout = git(ord, ["checkout", "-q", "main"]);
                    assert!(checkout.status.success(), "{checkout:?}");
                    fs::write(ord.work().join("conflict.txt"), "main\n").unwrap();
                    let add = git(ord, ["add", "conflict.txt"]);
                    assert!(add.status.success(), "{add:?}");
                    let commit = git(ord, ["commit", "-q", "-m", "main edit"]);
                    assert!(commit.status.success(), "{commit:?}");
                    pqvcs_cli_test_support::git::ok_ord_in_process(ord, &["git", "sync"]);
                    let checkout = git(ord, ["checkout", "-q", "topic"]);
                    assert!(checkout.status.success(), "{checkout:?}");
                    let rebase = git(ord, ["-c", "sequence.editor=true", "rebase", "-i", "main"]);
                    assert!(!rebase.status.success(), "rebase should stop: {rebase:?}");
                    assert!(ord.work().join(".git/rebase-merge").is_dir());
                })
            })
            .instantiate(name)
    }

    #[test]
    fn save_during_rebase_leaves_head_and_index_and_undo_refuses_without_force() {
        let ord = conflicting_interactive_rebase("git-rebase-in-progress");

        let head_before = fs::read(ord.work().join(".git/HEAD")).unwrap();
        let index_before = fs::read(ord.work().join(".git/index")).unwrap();
        let main_before = git_ok(&ord, &["rev-parse", "refs/heads/main"]);
        let topic_before = git_ok(&ord, &["rev-parse", "refs/heads/topic"]);
        fs::write(ord.work().join("during.txt"), "during rebase\n").unwrap();
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "during rebase"]);
        assert_eq!(fs::read(ord.work().join(".git/HEAD")).unwrap(), head_before);
        assert_eq!(
            fs::read(ord.work().join(".git/index")).unwrap(),
            index_before
        );
        assert_eq!(git_ok(&ord, &["rev-parse", "refs/heads/main"]), main_before);
        assert_eq!(
            git_ok(&ord, &["rev-parse", "refs/heads/topic"]),
            topic_before
        );

        let status = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["status"]);
        assert!(
            stdout(&status).contains("  git rebase in progress\n"),
            "{}",
            stdout(&status)
        );
        let undo = pqvcs_cli_test_support::git::run_ord_in_process(&ord, &["undo"]);
        assert_eq!(undo.status.code(), Some(1), "{undo:?}");
        let err = stderr(&undo);
        assert!(err.contains("Git rebase is in progress"), "{err}");
        assert!(err.contains("finish or abort it in Git"), "{err}");
        assert!(err.contains("--force"), "{err}");

        let abort = git(&ord, ["rebase", "--abort"]);
        assert!(abort.status.success(), "{abort:?}");
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);
        assert_eq!(git_ok(&ord, &["rev-parse", "refs/heads/main"]), main_before);
        assert_eq!(
            git_ok(&ord, &["rev-parse", "refs/heads/topic"]),
            topic_before
        );
    }

    #[test]
    fn save_during_rebase_then_continue_and_git_sync_reconciles() {
        let ord = conflicting_interactive_rebase("git-rebase-continue-sync");

        let main_before = git_ok(&ord, &["rev-parse", "refs/heads/main"]);
        let topic_before = git_ok(&ord, &["rev-parse", "refs/heads/topic"]);
        fs::write(ord.work().join("during.txt"), "during rebase\n").unwrap();
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "during rebase"]);
        assert_eq!(git_ok(&ord, &["rev-parse", "refs/heads/main"]), main_before);
        assert_eq!(
            git_ok(&ord, &["rev-parse", "refs/heads/topic"]),
            topic_before
        );

        fs::write(ord.work().join("conflict.txt"), "resolved\n").unwrap();
        let add = git(&ord, ["add", "conflict.txt"]);
        assert!(add.status.success(), "{add:?}");
        let cont = git(&ord, ["-c", "core.editor=true", "rebase", "--continue"]);
        assert!(cont.status.success(), "{cont:?}");

        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);
        assert_eq!(git_ok(&ord, &["rev-parse", "refs/heads/main"]), main_before);
        assert_ne!(
            git_ok(&ord, &["rev-parse", "refs/heads/topic"]),
            topic_before
        );
    }

    #[test]
    fn drifted_git_tag_is_parked_with_warning_and_avoids_same_name_branch_collision() {
        let ord = colocated_with_save_repo("git-import-drifted-tag");

        // Create both a branch `v1` and a tag `v1` at the same synced base commit.
        let checkout = git(&ord, ["checkout", "-q", "-b", "v1"]);
        assert!(checkout.status.success(), "{checkout:?}");
        ok_ord_in_process(&ord, &["tag", "set", "v1"]);
        ok_ord_in_process(&ord, &["git", "sync"]);
        let base_oid = String::from_utf8(git_ok(&ord, &["rev-parse", "HEAD"]))
            .unwrap()
            .trim()
            .to_owned();

        // Advance branch `v1` and tag `v1` in Ordinality without exporting to Git.
        fs::write(ord.work().join("ord-v1.txt"), "ord v1\n").unwrap();
        let missing_git = ord.dir().join("missing-git");
        let missing_env = [("ORD_GIT", Some(missing_git.as_os_str()))];
        let ord_save =
            run_ord_in_process_with_env(&ord, &ord.work(), ["save", "-m", "ord v1"], &missing_env);
        assert!(ord_save.status.success(), "{ord_save:?}");
        let ord_tag = run_ord_in_process_with_env(
            &ord,
            &ord.work(),
            ["tag", "set", "--force", "v1"],
            &missing_env,
        );
        assert!(ord_tag.status.success(), "{ord_tag:?}");

        // On the Git side, create a diverging commit for tag `v1` and another for branch `v1`.
        assert!(git(&ord, ["checkout", "-q", "--detach", &base_oid])
            .status
            .success());
        fs::write(ord.work().join("git-tag-v1.txt"), "git tag v1\n").unwrap();
        assert!(git(&ord, ["add", "git-tag-v1.txt"]).status.success());
        assert!(git(&ord, ["commit", "-q", "-m", "git tag v1 commit"])
            .status
            .success());
        let git_tag_oid = String::from_utf8(git_ok(&ord, &["rev-parse", "HEAD"]))
            .unwrap()
            .trim()
            .to_owned();
        assert!(git(&ord, ["tag", "-f", "v1", &git_tag_oid])
            .status
            .success());

        assert!(git(&ord, ["checkout", "-q", "v1"]).status.success());
        fs::write(ord.work().join("git-branch-v1.txt"), "git branch v1\n").unwrap();
        assert!(git(&ord, ["add", "git-branch-v1.txt"]).status.success());
        assert!(git(&ord, ["commit", "-q", "-m", "git branch v1 commit"])
            .status
            .success());
        let git_branch_oid = String::from_utf8(git_ok(&ord, &["rev-parse", "HEAD"]))
            .unwrap()
            .trim()
            .to_owned();

        let sync = ok_ord_in_process(&ord, &["git", "sync"]);
        let out = stdout(&sync);
        let err = stderr(&sync);

        // Both the drifted branch and drifted tag are parked under distinct refs.
        assert!(out.contains("Parked refs:\n"), "{out}");
        assert!(out.contains("  refs/ord/parked/v1/1\n"), "{out}");
        assert!(out.contains("  refs/ord/parked/tags%2Fv1/1\n"), "{out}");

        let tag_warn = err
            .lines()
            .find(|line| line.starts_with("parked parked:tags/v1:1 "))
            .unwrap_or_else(|| panic!("missing parked tag warning on stderr:\n{err}"));
        assert!(
            tag_warn.contains("(git ref refs/ord/parked/tags%2Fv1/1): git tag v1 commit;"),
            "{tag_warn}"
        );
        assert!(tag_warn.contains("ord cherry-pick "), "{tag_warn}");
        assert!(tag_warn.contains("ord restore --from "), "{tag_warn}");
        assert!(
            tag_warn.contains("git cherry-pick ")
                && tag_warn.contains("refs/ord/parked/tags%2Fv1/1"),
            "{tag_warn}"
        );

        let parked_tag =
            String::from_utf8(git_ok(&ord, &["rev-parse", "refs/ord/parked/tags%2Fv1/1"]))
                .unwrap()
                .trim()
                .to_owned();
        let parked_branch = String::from_utf8(git_ok(&ord, &["rev-parse", "refs/ord/parked/v1/1"]))
            .unwrap()
            .trim()
            .to_owned();
        assert_eq!(parked_tag, git_tag_oid);
        assert_eq!(parked_branch, git_branch_oid);

        // Ordinality's branch `v1` and tag `v1` win after export.
        assert_eq!(
            git_ok(&ord, &["show", "refs/tags/v1:ord-v1.txt"]),
            b"ord v1\n"
        );
        assert_eq!(
            git_ok(&ord, &["show", "refs/heads/v1:ord-v1.txt"]),
            b"ord v1\n"
        );
    }

    #[test]
    fn tag_drift_skips_parking_when_git_deletes_tag_or_ord_reaches_git_commit() {
        let ord = colocated_with_save_repo("git-import-tag-drift-edge-cases");

        // Create two synced tags `v-del` and `v-anc` at the base commit.
        ok_ord_in_process(&ord, &["tag", "set", "v-del"]);
        ok_ord_in_process(&ord, &["tag", "set", "v-anc"]);
        ok_ord_in_process(&ord, &["git", "sync"]);

        // Create a synced commit A on main so it's in the mapping, then advance Ordinality
        // to commit B (a child of A) without exporting to Git.
        save(&ord, "a.txt", "a\n", "commit A");
        let commit_a = String::from_utf8(git_ok(&ord, &["rev-parse", "HEAD"]))
            .unwrap()
            .trim()
            .to_owned();

        fs::write(ord.work().join("b.txt"), "b\n").unwrap();
        let missing_git = ord.dir().join("missing-git");
        let missing_env = [("ORD_GIT", Some(missing_git.as_os_str()))];
        let ord_save = run_ord_in_process_with_env(
            &ord,
            &ord.work(),
            ["save", "-m", "commit B"],
            &missing_env,
        );
        assert!(ord_save.status.success(), "{ord_save:?}");

        // In Ordinality (without Git), move both tags to commit B.
        for tag_name in ["v-del", "v-anc"] {
            let ord_tag = run_ord_in_process_with_env(
                &ord,
                &ord.work(),
                ["tag", "set", "--force", tag_name],
                &missing_env,
            );
            assert!(ord_tag.status.success(), "{ord_tag:?}");
        }

        // In Git, delete `v-del` and move `v-anc` to commit A (an ancestor of commit B).
        assert!(git(&ord, ["tag", "-d", "v-del"]).status.success());
        assert!(git(&ord, ["tag", "-f", "v-anc", &commit_a])
            .status
            .success());

        let sync = ok_ord_in_process(&ord, &["git", "sync"]);
        let out = stdout(&sync);
        let err = stderr(&sync);
        assert!(!out.contains("Parked refs:"), "{out}");
        assert!(!err.contains("parked "), "{err}");

        // Both tags point to commit B in Git after export.
        assert_eq!(git_ok(&ord, &["show", "refs/tags/v-del:b.txt"]), b"b\n");
        assert_eq!(git_ok(&ord, &["show", "refs/tags/v-anc:b.txt"]), b"b\n");
    }

    #[test]
    fn coalesced_import_and_snapshot_chains_ops_reconciles_head_and_persists_wc_state() {
        use pqvcs_cli::head::{self, LocalHead};
        use pqvcs_cli::wc::state::WcState;
        use pqvcs_kernel::history::{Change, View};
        use pqvcs_kernel::record::op_type;

        let ord = colocated_with_save_repo("git-import-coalesced-snapshot");
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["switch", "main"]);

        // Switch Git to a new branch, commit a file, and leave a dirty working-copy edit
        // so `ord status --json` must run both GIT_IMPORT and SNAPSHOT in one coalesced batch.
        assert!(git(&ord, ["checkout", "-q", "-b", "feat/coalesce"])
            .status
            .success());
        fs::write(ord.work().join("committed.txt"), "from git\n").unwrap();
        assert!(git(&ord, ["add", "committed.txt"]).status.success());
        assert!(git(&ord, ["commit", "-q", "-m", "branch commit"])
            .status
            .success());
        fs::write(ord.work().join("dirty.txt"), "dirty working copy\n").unwrap();

        let out = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["status", "--json"]);
        assert!(out.status.success(), "{out:?}");

        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (index, _) = OpIndex::open_read_only(&repo).unwrap();
        let ops = index.ops();
        assert!(ops.len() >= 2, "expected at least 2 ops, got {}", ops.len());
        let import_op = &ops[ops.len() - 2];
        let snap_op = &ops[ops.len() - 1];

        assert_eq!(import_op.op_type, op_type::GIT_IMPORT);
        assert_eq!(snap_op.op_type, op_type::SNAPSHOT);
        // SNAPSHOT's input view must chain directly from GIT_IMPORT's output view.
        assert_eq!(
            snap_op.input_view.as_ref(),
            Some(&import_op.output_view),
            "SNAPSHOT must chain from GIT_IMPORT's output view"
        );
        // Signed oplog records must chain previous op IDs in order.
        let records = index.read_all_records().unwrap();
        let snap_signed = records[snap_op.position].to_signed().unwrap();
        let snap_record: pqvcs_kernel::record::LocalOperationRecord =
            snap_signed.decode_record().unwrap();
        assert_eq!(
            snap_record.previous,
            import_op.op_id.digest(),
            "SNAPSHOT record.previous must reference GIT_IMPORT op ID"
        );

        // `.ord/head` must have adopted `feat/coalesce` and recorded the transition
        // against the GIT_IMPORT op ID (not the SNAPSHOT op ID).
        assert_eq!(
            head::read(&repo).unwrap(),
            Some(LocalHead::Attached(b"feat/coalesce".to_vec()))
        );
        let head_contents = fs::read_to_string(repo.workspace_dir().join("head")).unwrap();
        assert!(
            head_contents.contains(&import_op.op_id.render()),
            "expected .ord/head history to contain GIT_IMPORT op ID {}, got: {head_contents}",
            import_op.op_id.render()
        );
        assert!(
            !head_contents.contains(&snap_op.op_id.render()),
            "expected .ord/head history not to reference SNAPSHOT op ID {}",
            snap_op.op_id.render()
        );

        // Final WcState must be persisted with both the imported and dirty files
        // and its base_tree must match the SNAPSHOT working-copy tree.
        let wc_state = WcState::load(&repo).unwrap();
        assert!(wc_state.records.contains_key(b"committed.txt".as_slice()));
        assert!(wc_state.records.contains_key(b"dirty.txt".as_slice()));
        let snap_view = View::decode(&repo.store().get(&snap_op.output_view).unwrap()).unwrap();
        let snap_wc_id = repo.workspace_working_copy(&snap_view).unwrap();
        let snap_wc = Change::decode(&repo.store().get(snap_wc_id).unwrap()).unwrap();
        assert_eq!(wc_state.base_tree.as_ref(), Some(&snap_wc.tree));
        assert_eq!(repo.read_wc_rev().unwrap().as_ref(), Some(snap_wc_id));
    }

    #[test]
    fn scan_error_before_barrier_one_leaves_oplog_and_head_unchanged() {
        use pqvcs_cli::head::{self, LocalHead};

        let ord = colocated_with_save_repo("git-import-scan-error-rollback");
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["switch", "main"]);

        // Record baseline oplog length, op count, and `.ord/head` before the external Git commit.
        let (ops_before, oplog_len_before, head_before) = {
            let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
            let (index, _) = OpIndex::open_read_only(&repo).unwrap();
            let oplog_len = fs::metadata(repo.dir().join("oplog")).unwrap().len();
            let current_head = head::read(&repo).unwrap();
            (index.ops().len(), oplog_len, current_head)
        };
        assert_eq!(head_before, Some(LocalHead::Attached(b"main".to_vec())));

        // Create a new Git branch and commit so stage_import_before_snapshot stages a full
        // GIT_IMPORT (including a `.ord/head` transition to `feat/rollback`).
        assert!(git(&ord, ["checkout", "-q", "-b", "feat/rollback"])
            .status
            .success());
        fs::write(ord.work().join("rollback.txt"), "should not commit\n").unwrap();
        assert!(git(&ord, ["add", "rollback.txt"]).status.success());
        assert!(git(&ord, ["commit", "-q", "-m", "branch commit"])
            .status
            .success());

        // Trigger a deterministic failure during the working-copy scan setup after
        // `stage_import_before_snapshot` has staged objects into the shared batch,
        // before Barrier 1 (`batch.finish()`) runs: enable sparse-checkout and
        // corrupt `.git/index` so `git_wc_rules` (`index::sparse_paths`) fails.
        let git_info = ord.work().join(".git").join("info");
        fs::create_dir_all(&git_info).unwrap();
        fs::write(git_info.join("sparse-checkout"), "/*\n").unwrap();
        assert!(git(&ord, ["config", "core.sparseCheckout", "true"])
            .status
            .success());
        let git_index = ord.work().join(".git").join("index");
        let saved_index = fs::read(&git_index).unwrap();
        fs::write(&git_index, b"CORRUPT_INDEX").unwrap();

        let failed = pqvcs_cli_test_support::git::run_ord_in_process(&ord, &["status", "--json"]);
        assert!(
            !failed.status.success(),
            "expected status to fail before Barrier 1, got: {failed:?}"
        );

        // Verify `.ord/oplog` and `.ord/head` are completely unchanged and no stray temp files
        // were left behind by the dropped `FsStoreBatch`.
        {
            let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
            let (index, _) = OpIndex::open_read_only(&repo).unwrap();
            assert_eq!(index.ops().len(), ops_before);
            assert_eq!(
                fs::metadata(repo.dir().join("oplog")).unwrap().len(),
                oplog_len_before
            );
            assert_eq!(head::read(&repo).unwrap(), head_before);
        }

        // Restore `.git/index` and confirm a subsequent `ord status --json` succeeds cleanly.
        fs::write(&git_index, saved_index).unwrap();
        let recovered = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["status", "--json"]);
        assert!(recovered.status.success(), "{recovered:?}");
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        assert_eq!(
            head::read(&repo).unwrap(),
            Some(LocalHead::Attached(b"feat/rollback".to_vec()))
        );
    }
}
