//! Isolated scratch Git repositories for bridge integration tests.

pub(super) use crate::common::git::{
    append_git_config, git, git_executable, init_git, init_git_on_branch, isolate_git,
    verify_git_version, RepoTemplate,
};

#[cfg(test)]
mod tests {
    use std::process::Output;

    use super::*;
    use crate::common::Sor;
    use ::pqvcs_kernel::record::op_type;
    use pqvcs_cli::ops::OpIndex;
    use pqvcs_cli::repo::{LockMode, Repo};
    use std::fs;

    fn run_sor(sor: &Sor, args: &[&str]) -> Output {
        let mut command = sor.command(args);
        isolate_git(&mut command, sor);
        command.output().unwrap()
    }

    fn op_types(sor: &Sor) -> Vec<u64> {
        let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open(&repo).unwrap();
        idx.ops().iter().map(|op| op.op_type).collect()
    }

    #[test]
    fn git_helpers_leave_m2_commands_working() {
        let sor = Sor::shared("git-scaffold");
        init_git(&sor, "true");
        assert!(sor.work().join(".git").is_dir());
        let config = git(&sor, ["config", "--local", "--get", "core.autocrlf"]);
        assert!(config.status.success(), "{config:?}");
        assert_eq!(String::from_utf8_lossy(&config.stdout).trim(), "true");
        for (var, identity) in [
            ("GIT_AUTHOR_IDENT", "Sor Test Author <author@ord.invalid>"),
            (
                "GIT_COMMITTER_IDENT",
                "Sor Test Committer <committer@ord.invalid>",
            ),
        ] {
            let out = git(&sor, ["var", var]);
            assert!(out.status.success(), "{out:?}");
            assert!(String::from_utf8_lossy(&out.stdout).starts_with(identity));
        }

        let conflict = run_sor(&sor, &["init", "--git", "--no-git"]);
        assert_eq!(conflict.status.code(), Some(2), "{conflict:?}");

        for args in [
            &["init", "--git"][..],
            &["status"],
            &["save", "--allow-empty"],
            &["restore", "--force"],
            &["undo", "--force"],
        ] {
            let out = run_sor(&sor, args);
            assert!(out.status.success(), "ord {args:?}: {out:?}");
        }
        assert!(sor.work().join(".sor/git/config").is_file());

        for action in ["colocate", "sync"] {
            let out = run_sor(&sor, &["git", action]);
            assert!(out.status.success(), "ord git {action}: {out:?}");
        }
    }

    #[test]
    fn git_colocate_records_the_first_sync_and_a_second_one_is_a_noop() {
        let sor = Sor::shared("git-colocate-live");
        let init = run_sor(&sor, &["init", "--no-git"]);
        assert!(init.status.success(), "{init:?}");
        assert!(!sor.work().join(".git").exists());
        assert!(!sor.work().join(".sor/git/config").exists());

        let first = run_sor(&sor, &["git", "colocate"]);
        assert!(first.status.success(), "{first:?}");
        let stdout = String::from_utf8_lossy(&first.stdout);
        assert!(stdout.contains("colocated with Git"), "{stdout}");
        assert!(sor.work().join(".git").is_dir());
        assert!(sor.work().join(".sor/.git").is_dir());
        assert!(sor.work().join(".sor/git/config").is_file());
        assert!(
            op_types(&sor).contains(&op_type::GIT_EXPORT),
            "colocate did not record the first export: {:?}",
            op_types(&sor)
        );

        let oplog_before = fs::read(sor.work().join(".sor/oplog")).unwrap();
        let second = run_sor(&sor, &["git", "colocate"]);
        assert!(second.status.success(), "{second:?}");
        let stdout = String::from_utf8_lossy(&second.stdout);
        assert!(stdout.contains("already colocated"), "{stdout}");
        assert_eq!(
            fs::read(sor.work().join(".sor/oplog")).unwrap(),
            oplog_before,
            "a second colocate changed the operation log"
        );
    }

    #[test]
    fn git_sync_prepares_the_working_copy_and_reports() {
        let sor = Sor::shared("git-sync-live");
        let init = run_sor(&sor, &["init"]);
        assert!(init.status.success(), "{init:?}");
        assert!(sor.work().join(".sor/git/config").is_file());
        fs::write(sor.work().join("new.txt"), b"new\n").unwrap();
        let before = op_types(&sor);

        let out = run_sor(&sor, &["git", "sync"]);
        assert!(out.status.success(), "{out:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("Git sync: nothing changed."), "{stdout}");
        let after = op_types(&sor);
        assert_eq!(after.len(), before.len() + 1, "{before:?} -> {after:?}");
        assert_eq!(after.last(), Some(&op_type::SNAPSHOT));
    }

    #[test]
    fn enabled_git_commands_do_not_create_extra_device_keys() {
        let sor = Sor::new("git-command-keys");
        let init = run_sor(&sor, &["init"]);
        assert!(init.status.success(), "{init:?}");
        let keys_before = fs::read_dir(sor.key_dir()).unwrap().count();
        assert!(keys_before > 0, "ord init created no device key");

        for action in ["colocate", "sync"] {
            let out = run_sor(&sor, &["git", action]);
            assert!(out.status.success(), "ord git {action}: {out:?}");
            assert_eq!(
                fs::read_dir(sor.key_dir()).unwrap().count(),
                keys_before,
                "ord git {action} created another device key"
            );
        }
    }

    #[test]
    fn init_git_optout_and_unusable_git_leave_the_repository_usable() {
        let opted_out = Sor::new("git-init-opted-out");
        let init = run_sor(&opted_out, &["init", "--no-git"]);
        assert!(init.status.success(), "{init:?}");
        assert!(!opted_out.work().join(".git").exists());
        assert!(!opted_out.work().join(".sor/git/config").exists());
        assert!(fs::read_dir(opted_out.key_dir()).unwrap().next().is_some());
        let status = run_sor(&opted_out, &["status"]);
        assert!(status.status.success(), "{status:?}");

        let no_git = Sor::new("git-init-unavailable");
        let missing_git = no_git.dir().join("missing-git");
        let mut init = no_git.command(["init"]);
        isolate_git(&mut init, &no_git);
        init.env("ORD_GIT", &missing_git);
        let init = init.output().unwrap();
        assert!(init.status.success(), "{init:?}");
        let stderr = String::from_utf8_lossy(&init.stderr);
        assert_eq!(
            stderr.matches("Git colocation is off").count(),
            1,
            "{stderr}"
        );
        assert!(stderr.contains("ord git colocate"), "{stderr}");
        assert!(!no_git.work().join(".git").exists());
        assert!(!no_git.work().join(".sor/git/config").exists());
        assert!(fs::read_dir(no_git.key_dir()).unwrap().next().is_some());
        let status = no_git.run(["status"]);
        assert!(status.status.success(), "{status:?}");
    }

    #[test]
    fn log_who_and_verify_do_not_run_the_bridge() {
        let sor = Sor::shared("git-readonly-commands");
        let init = run_sor(&sor, &["init"]);
        assert!(init.status.success(), "{init:?}");
        assert!(sor.work().join(".sor/git/config").is_file());

        // A malformed pending export would make `prepare` fail before the
        // command's own work. The read-only commands must not call it.
        fs::write(
            sor.work().join(".sor/git/export-pending"),
            b"not a valid marker\n",
        )
        .unwrap();
        for args in [&["log"][..], &["who"]] {
            let out = run_sor(&sor, args);
            assert!(out.status.success(), "ord {args:?}: {out:?}");
        }

        // verify reads the signed log and does not sync, so it must not run
        // the bridge's recovery path, which would report this malformed marker.
        let verify = run_sor(&sor, &["verify"]);
        let stderr = String::from_utf8_lossy(&verify.stderr);
        assert!(
            !stderr.contains("export marker"),
            "verify ran the Git bridge: {verify:?}"
        );
    }

    #[test]
    fn two_sor_saves_do_not_drop_a_git_only_commit_from_main() {
        let sor = Sor::shared("git-commit-preserved");
        let run_sor = |args: &[&str]| {
            let mut command = sor.command(args);
            isolate_git(&mut command, &sor);
            command.output().unwrap()
        };

        let init = run_sor(&["init"]);
        assert!(init.status.success(), "{init:?}");
        assert!(sor.work().join(".git").is_dir());
        assert!(sor.work().join(".sor/git/config").is_file());

        std::fs::write(sor.work().join("git-only.txt"), "from git\n").unwrap();
        let add = git(&sor, ["add", "git-only.txt"]);
        assert!(add.status.success(), "{add:?}");
        let commit = git(&sor, ["commit", "-m", "git-only commit"]);
        assert!(commit.status.success(), "{commit:?}");

        let head = git(&sor, ["symbolic-ref", "HEAD"]);
        assert!(head.status.success(), "{head:?}");
        assert_eq!(
            String::from_utf8_lossy(&head.stdout).trim(),
            "refs/heads/main"
        );
        let tip_before = git(&sor, ["rev-parse", "refs/heads/main"]);
        assert!(tip_before.status.success(), "{tip_before:?}");
        let git_tip = String::from_utf8_lossy(&tip_before.stdout)
            .trim()
            .to_owned();
        assert!(!git_tip.is_empty());

        for (i, content) in [(1, "first ord edit\n"), (2, "second ord edit\n")] {
            std::fs::write(sor.work().join("sor-edit.txt"), content).unwrap();
            let save = run_sor(&["save", "-m", &format!("ord save {i}")]);
            assert!(save.status.success(), "save {i}: {save:?}");

            let tip_after = git(&sor, ["rev-parse", "refs/heads/main"]);
            assert!(tip_after.status.success(), "save {i}: {tip_after:?}");
            assert_ne!(
                String::from_utf8_lossy(&tip_after.stdout).trim(),
                git_tip,
                "save {i} was not exported to refs/heads/main"
            );
            let ancestor = git(
                &sor,
                [
                    "merge-base",
                    "--is-ancestor",
                    git_tip.as_str(),
                    "refs/heads/main",
                ],
            );
            assert!(
                ancestor.status.success(),
                "save {i} dropped the Git-only commit from refs/heads/main: {ancestor:?}"
            );
        }
    }

    #[test]
    fn a_save_editing_a_reused_directory_keeps_its_git_only_paths() {
        let sor = Sor::shared("git-reused-foreign");
        let init = run_sor(&sor, &["init"]);
        assert!(init.status.success(), "{init:?}");
        let ok = |out: Output| {
            assert!(out.status.success(), "{out:?}");
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };

        fs::create_dir_all(sor.work().join("docs")).unwrap();
        fs::write(sor.work().join("docs/readme"), "readme\n").unwrap();
        ok(git(&sor, ["add", "docs/readme"]));
        let data = ok(git(&sor, ["hash-object", "-w", "--stdin"]));
        let alias = format!("100644,{data},docs/sor~1/data");
        ok(git(&sor, ["update-index", "--add", "--cacheinfo", &alias]));
        ok(git(
            &sor,
            ["commit", "-q", "-m", "docs with a reserved alias"],
        ));
        fs::write(sor.work().join("top.txt"), "top\n").unwrap();
        ok(git(&sor, ["add", "top.txt"]));
        ok(git(&sor, ["commit", "-q", "-m", "root file only"]));

        fs::write(sor.work().join("docs/readme"), "edited\n").unwrap();
        let save = run_sor(&sor, &["save", "-m", "edit docs"]);
        assert!(save.status.success(), "{save:?}");

        let paths = ok(git(
            &sor,
            ["ls-tree", "-r", "--name-only", "refs/heads/main"],
        ));
        assert!(
            paths.lines().any(|path| path == "docs/sor~1/data"),
            "{paths}"
        );
        let readme = ok(git(&sor, ["show", "refs/heads/main:docs/readme"]));
        assert_eq!(readme, "edited");
    }

    #[test]
    fn git_commands_refuse_key_dir_inside_working_copy_without_creating_key() {
        let sor = Sor::new("git-key-dir-in-wc");
        let init = sor.run(["init", "--no-git"]);
        assert!(init.status.success(), "{init:?}");

        let inside_keys = sor.work().join("leaked-keys");
        for action in ["colocate", "sync"] {
            let mut command = sor.command(["git", action]);
            isolate_git(&mut command, &sor);
            command.env("PQVCS_KEY_DIR", &inside_keys);
            let out = command.output().unwrap();
            assert!(
                !out.status.success(),
                "ord git {action} should refuse PQVCS_KEY_DIR inside working copy: {out:?}"
            );
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("refusing to use key store")
                    && stderr.contains("inside working copy"),
                "ord git {action}: {stderr}"
            );
            assert!(
                !stderr.contains("Created device key"),
                "ord git {action} unexpectedly created a key: {stderr}"
            );
            assert!(
                !inside_keys.exists(),
                "ord git {action} created PQVCS_KEY_DIR inside the working copy"
            );
        }
    }
}
