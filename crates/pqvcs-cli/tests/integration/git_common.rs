//! Integration tests for scratch Git repository helpers and basic Git bridge flows.

mod agent_helpers;
pub(crate) use agent_helpers::{
    agent_git_helper_command, agent_git_in_process_args, agent_git_prefix_args,
};

#[cfg(test)]
mod tests {
    use std::fs;
    use std::process::Output;

    use crate::in_process_runner::run_ord_in_process_with_env;
    use ::pqvcs_kernel::record::op_type;
    use pqvcs_cli_test_support::git::{colocated_repo, git, init_git, parse_cat_file_batch};
    use pqvcs_cli_test_support::{op_types, OrdHarness};

    fn run_ord(ord: &OrdHarness, args: &[&str]) -> Output {
        crate::in_process_runner::run_ord_in_process(ord, args)
    }

    #[test]
    fn git_helpers_leave_m2_commands_working() {
        let ord = OrdHarness::shared("git-scaffold");
        init_git(&ord, "true");
        assert!(ord.work().join(".git").is_dir());
        let config = git(&ord, ["config", "--local", "--get", "core.autocrlf"]);
        assert!(config.status.success(), "{config:?}");
        assert_eq!(String::from_utf8_lossy(&config.stdout).trim(), "true");
        for (var, identity) in [
            ("GIT_AUTHOR_IDENT", "Ord Test Author <author@ord.invalid>"),
            (
                "GIT_COMMITTER_IDENT",
                "Ord Test Committer <committer@ord.invalid>",
            ),
        ] {
            let out = git(&ord, ["var", var]);
            assert!(out.status.success(), "{out:?}");
            assert!(String::from_utf8_lossy(&out.stdout).starts_with(identity));
        }

        let conflict = run_ord(&ord, &["init", "--git", "--no-git"]);
        assert_eq!(conflict.status.code(), Some(2), "{conflict:?}");

        for args in [
            &["init", "--git"][..],
            &["status"],
            &["save", "--allow-empty"],
            &["restore", "--force"],
            &["undo", "--force"],
        ] {
            let out = run_ord(&ord, args);
            assert!(out.status.success(), "ord {args:?}: {out:?}");
        }
        assert!(ord.work().join(".ord/git/config").is_file());

        for action in ["colocate", "sync"] {
            let out = run_ord(&ord, &["git", action]);
            assert!(out.status.success(), "ord git {action}: {out:?}");
        }
    }

    #[test]
    fn git_colocate_records_the_first_sync_and_a_second_one_is_a_noop() {
        let ord = OrdHarness::shared("git-colocate-live");
        let init = run_ord(&ord, &["init", "--no-git"]);
        assert!(init.status.success(), "{init:?}");
        assert!(!ord.work().join(".git").exists());
        assert!(!ord.work().join(".ord/git/config").exists());

        let first = run_ord(&ord, &["git", "colocate"]);
        assert!(first.status.success(), "{first:?}");
        let stdout = String::from_utf8_lossy(&first.stdout);
        assert!(stdout.contains("colocated with Git"), "{stdout}");
        assert!(ord.work().join(".git").is_dir());
        assert!(ord.work().join(".ord/.git").is_dir());
        assert!(ord.work().join(".ord/git/config").is_file());
        assert!(
            op_types(&ord).contains(&op_type::GIT_EXPORT),
            "colocate did not record the first export: {:?}",
            op_types(&ord)
        );

        let oplog_before = fs::read(ord.work().join(".ord/oplog")).unwrap();
        let second = run_ord(&ord, &["git", "colocate"]);
        assert!(second.status.success(), "{second:?}");
        let stdout = String::from_utf8_lossy(&second.stdout);
        assert!(stdout.contains("already colocated"), "{stdout}");
        assert_eq!(
            fs::read(ord.work().join(".ord/oplog")).unwrap(),
            oplog_before,
            "a second colocate changed the operation log"
        );
    }

    #[test]
    fn git_sync_prepares_the_working_copy_and_reports() {
        let ord = colocated_repo("git-sync-live");
        assert!(ord.work().join(".ord/git/config").is_file());
        fs::write(ord.work().join("new.txt"), b"new\n").unwrap();
        let before = op_types(&ord);

        let out = run_ord(&ord, &["git", "sync"]);
        assert!(out.status.success(), "{out:?}");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("Git sync: nothing changed."), "{stdout}");
        let after = op_types(&ord);
        assert_eq!(after.len(), before.len() + 1, "{before:?} -> {after:?}");
        assert_eq!(after.last(), Some(&op_type::SNAPSHOT));
    }

    #[test]
    fn enabled_git_commands_do_not_create_extra_device_keys() {
        let ord = OrdHarness::new("git-command-keys");
        let init = run_ord(&ord, &["init"]);
        assert!(init.status.success(), "{init:?}");
        let keys_before = fs::read_dir(ord.key_dir()).unwrap().count();
        assert!(keys_before > 0, "ord init created no device key");

        for action in ["colocate", "sync"] {
            let out = run_ord(&ord, &["git", action]);
            assert!(out.status.success(), "ord git {action}: {out:?}");
            assert_eq!(
                fs::read_dir(ord.key_dir()).unwrap().count(),
                keys_before,
                "ord git {action} created another device key"
            );
        }
    }

    #[test]
    fn init_git_optout_and_unusable_git_leave_the_repository_usable() {
        let opted_out = OrdHarness::new("git-init-opted-out");
        let init = run_ord(&opted_out, &["init", "--no-git"]);
        assert!(init.status.success(), "{init:?}");
        assert!(!opted_out.work().join(".git").exists());
        assert!(!opted_out.work().join(".ord/git/config").exists());
        assert!(fs::read_dir(opted_out.key_dir()).unwrap().next().is_some());
        let status = run_ord(&opted_out, &["status"]);
        assert!(status.status.success(), "{status:?}");

        let no_git = OrdHarness::new("git-init-unavailable");
        let missing_git = no_git.dir().join("missing-git");
        let init = run_ord_in_process_with_env(
            &no_git,
            &no_git.work(),
            ["init"],
            &[("ORD_GIT", Some(missing_git.as_os_str()))],
        );
        assert!(init.status.success(), "{init:?}");
        let stderr = String::from_utf8_lossy(&init.stderr);
        assert_eq!(
            stderr.matches("Git colocation is off").count(),
            1,
            "{stderr}"
        );
        assert!(stderr.contains("ord git colocate"), "{stderr}");
        assert!(!no_git.work().join(".git").exists());
        assert!(!no_git.work().join(".ord/git/config").exists());
        assert!(fs::read_dir(no_git.key_dir()).unwrap().next().is_some());
        let status = run_ord(&no_git, &["status"]);
        assert!(status.status.success(), "{status:?}");
    }

    #[test]
    fn log_who_and_verify_do_not_run_the_bridge() {
        let ord = colocated_repo("git-readonly-commands");
        assert!(ord.work().join(".ord/git/config").is_file());

        // A malformed pending export would make `prepare` fail before the
        // command's own work. `log` and `who` must not call it.
        let marker = ord.work().join(".ord/git/export-pending");
        fs::write(&marker, b"not a valid marker\n").unwrap();
        for args in [&["log"][..], &["who"]] {
            let out = run_ord(&ord, args);
            assert!(out.status.success(), "ord {args:?}: {out:?}");
        }

        // `verify` validates local metadata read-only (including `.ord/git/export-pending`)
        // without running the Git bridge or invoking `git`. Point `ORD_GIT` at a
        // nonexistent binary so any bridge invocation would fail on missing Git.
        let missing_git = ord.dir().join("missing-git");
        let run_verify_without_git = || {
            run_ord_in_process_with_env(
                &ord,
                &ord.work(),
                ["verify"],
                &[("ORD_GIT", Some(missing_git.as_os_str()))],
            )
        };

        let verify_corrupt = run_verify_without_git();
        assert!(!verify_corrupt.status.success(), "{verify_corrupt:?}");
        let corrupt_stderr = String::from_utf8_lossy(&verify_corrupt.stderr);
        assert!(
            corrupt_stderr.contains("corrupt local metadata")
                && corrupt_stderr.contains("export-pending"),
            "expected read-only corrupt local metadata error: {verify_corrupt:?}"
        );
        assert_eq!(
            fs::read(&marker).unwrap(),
            b"not a valid marker\n",
            "verify must not modify .ord/git/export-pending"
        );

        // With a valid pending export marker, `verify` must succeed without
        // invoking Git or running the bridge's recovery path.
        let valid_id = "sha384:000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
        let valid_marker = format!("sync = {valid_id}\nfrom = none\n");
        fs::write(&marker, &valid_marker).unwrap();
        let verify_valid = run_verify_without_git();
        assert!(
            verify_valid.status.success(),
            "verify ran the Git bridge or failed on a valid export marker: {verify_valid:?}"
        );
        assert_eq!(
            fs::read_to_string(&marker).unwrap(),
            valid_marker,
            "verify must leave a valid .ord/git/export-pending marker intact"
        );
    }

    #[test]
    fn two_ord_saves_do_not_drop_a_git_only_commit_from_main() {
        let ord = colocated_repo("git-commit-preserved");
        let run_ord = |args: &[&str]| run_ord(&ord, args);

        assert!(ord.work().join(".git").is_dir());
        assert!(ord.work().join(".ord/git/config").is_file());

        std::fs::write(ord.work().join("git-only.txt"), "from git\n").unwrap();
        let add = git(&ord, ["add", "git-only.txt"]);
        assert!(add.status.success(), "{add:?}");
        let commit = git(&ord, ["commit", "-m", "git-only commit"]);
        assert!(commit.status.success(), "{commit:?}");

        let head = git(&ord, ["symbolic-ref", "HEAD"]);
        assert!(head.status.success(), "{head:?}");
        assert_eq!(
            String::from_utf8_lossy(&head.stdout).trim(),
            "refs/heads/main"
        );
        let tip_before = git(&ord, ["rev-parse", "refs/heads/main"]);
        assert!(tip_before.status.success(), "{tip_before:?}");
        let git_tip = String::from_utf8_lossy(&tip_before.stdout)
            .trim()
            .to_owned();
        assert!(!git_tip.is_empty());

        for (i, content) in [(1, "first ord edit\n"), (2, "second ord edit\n")] {
            std::fs::write(ord.work().join("ord-edit.txt"), content).unwrap();
            let save = run_ord(&["save", "-m", &format!("ord save {i}")]);
            assert!(save.status.success(), "save {i}: {save:?}");

            let tip_after = git(&ord, ["rev-parse", "refs/heads/main"]);
            assert!(tip_after.status.success(), "save {i}: {tip_after:?}");
            assert_ne!(
                String::from_utf8_lossy(&tip_after.stdout).trim(),
                git_tip,
                "save {i} was not exported to refs/heads/main"
            );
            let ancestor = git(
                &ord,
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
        let ord = colocated_repo("git-reused-foreign");
        let ok = |out: Output| {
            assert!(out.status.success(), "{out:?}");
            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };

        fs::create_dir_all(ord.work().join("docs")).unwrap();
        fs::write(ord.work().join("docs/readme"), "readme\n").unwrap();
        ok(git(&ord, ["add", "docs/readme"]));
        let data = ok(git(&ord, ["hash-object", "-w", "--stdin"]));
        let alias = format!("100644,{data},docs/ord~1/data");
        ok(git(&ord, ["update-index", "--add", "--cacheinfo", &alias]));
        ok(git(
            &ord,
            ["commit", "-q", "-m", "docs with a reserved alias"],
        ));
        fs::write(ord.work().join("top.txt"), "top\n").unwrap();
        ok(git(&ord, ["add", "top.txt"]));
        ok(git(&ord, ["commit", "-q", "-m", "root file only"]));

        fs::write(ord.work().join("docs/readme"), "edited\n").unwrap();
        let save = run_ord(&ord, &["save", "-m", "edit docs"]);
        assert!(save.status.success(), "{save:?}");

        let paths = ok(git(
            &ord,
            ["ls-tree", "-r", "--name-only", "refs/heads/main"],
        ));
        assert!(
            paths.lines().any(|path| path == "docs/ord~1/data"),
            "{paths}"
        );
        let readme = ok(git(&ord, ["show", "refs/heads/main:docs/readme"]));
        assert_eq!(readme, "edited");
    }

    #[test]
    fn git_commands_refuse_key_dir_inside_working_copy_without_creating_key() {
        let ord = OrdHarness::new("git-key-dir-in-wc");
        let init = run_ord(&ord, &["init", "--no-git"]);
        assert!(init.status.success(), "{init:?}");

        let inside_keys = ord.work().join("leaked-keys");
        for action in ["colocate", "sync"] {
            let out = run_ord_in_process_with_env(
                &ord,
                &ord.work(),
                ["git", action],
                &[("PQVCS_KEY_DIR", Some(inside_keys.as_os_str()))],
            );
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

    #[test]
    fn parse_cat_file_batch_handles_binary_frames_and_errors() {
        assert!(parse_cat_file_batch(b"", Some(&[])).unwrap().is_empty());
        assert!(parse_cat_file_batch(b"", None).unwrap().is_empty());

        let id1 = "1111111111111111111111111111111111111111";
        let id2 = "2222222222222222222222222222222222222222";
        let body1 = b"\x00hello\r\nworld\n\xff";
        let body2 = b"";
        let mut stream = Vec::new();
        stream.extend_from_slice(format!("{id1} blob {}\r\n", body1.len()).as_bytes());
        stream.extend_from_slice(body1);
        stream.push(b'\n');
        stream.extend_from_slice(format!("{id2} tree {}\n", body2.len()).as_bytes());
        stream.extend_from_slice(body2);
        stream.push(b'\n');

        let parsed = parse_cat_file_batch(&stream, Some(&[id1, id2])).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[id1], ("blob".to_owned(), body1.to_vec()));
        assert_eq!(parsed[id2], ("tree".to_owned(), body2.to_vec()));

        let parsed_all = parse_cat_file_batch(&stream, None).unwrap();
        assert_eq!(parsed_all, parsed);

        assert!(parse_cat_file_batch(format!("{id1} missing\n").as_bytes(), Some(&[id1])).is_err());
        assert!(parse_cat_file_batch(&stream, Some(&[id2, id1])).is_err());
        assert!(parse_cat_file_batch(&stream, Some(&[id1])).is_err());
        assert!(parse_cat_file_batch(&stream[..stream.len() - 1], Some(&[id1, id2])).is_err());
        assert!(parse_cat_file_batch(b"bad header\n", None).is_err());
    }

    #[test]
    fn repo_template_instantiate_rebases_config_cache_for_warm_hit() {
        use pqvcs_cli::git::config::{read_cache, read_cache_valid_at};
        use pqvcs_cli_test_support::git::{init_default_in_process, isolate_git_env, RepoTemplate};
        use pqvcs_cli_test_support::shared_keys;

        let template =
            RepoTemplate::sharing_keys("config-cache-rebase-template", shared_keys(), |ord| {
                init_git(ord, "false");
                init_default_in_process(ord);
            });
        let ord = template.instantiate("config-cache-rebase-case");

        let cache = read_cache(&ord.work().join(".ord/git/config-cache"))
            .expect("instantiated template should have a valid config-cache");
        assert_eq!(cache.git_dir, ord.work().join(".git"));
        assert_eq!(
            cache.home.as_deref(),
            Some(ord.dir().as_os_str().as_encoded_bytes())
        );
        assert_eq!(
            cache.userprofile.as_deref(),
            Some(ord.dir().as_os_str().as_encoded_bytes())
        );
        assert_eq!(
            cache.xdg_config_home.as_deref(),
            Some(ord.dir().join(".config").as_os_str().as_encoded_bytes())
        );

        let _env = isolate_git_env(&ord);
        let valid = read_cache_valid_at(&ord.work()).unwrap();
        assert!(
            valid.is_some(),
            "rebased config-cache should validate as a warm hit without spawning Git"
        );
    }

    #[test]
    fn repo_template_instantiate_invalidates_cache_after_git_config_mutation() {
        use pqvcs_cli::git::config::read_cache_valid_at;
        use pqvcs_cli_test_support::git::{append_git_config, isolate_git_env};

        let ord = colocated_repo("config-cache-mutate-case");
        let _env = isolate_git_env(&ord);
        assert!(
            read_cache_valid_at(&ord.work()).unwrap().is_some(),
            "fresh colocated_repo instance should hit warm config-cache"
        );

        append_git_config(&ord, "\n[user]\n\tname = Mutated Author\n");
        assert!(
            read_cache_valid_at(&ord.work()).unwrap().is_none(),
            "mutating .git/config after RepoTemplate::instantiate must invalidate config-cache"
        );
    }

    #[test]
    fn repo_template_instantiate_without_config_cache_is_noop() {
        use pqvcs_cli_test_support::git::RepoTemplate;
        use pqvcs_cli_test_support::{init_repo, shared_keys};

        let template =
            RepoTemplate::sharing_keys("config-cache-noop-template", shared_keys(), |ord| {
                init_repo(ord);
            });
        let ord = template.instantiate("config-cache-noop-case");
        assert!(!ord.work().join(".ord/git/config-cache").exists());
    }

    #[test]
    fn rebase_config_cache_aborts_on_missing_file_or_candidate_presence_change() {
        use pqvcs_cli::git::config::read_cache_valid_at;
        use pqvcs_cli_test_support::fixture::copy_dir_linking_objects;
        use pqvcs_cli_test_support::git::{
            init_default_in_process, isolate_git_env, rebase_config_cache, RepoTemplate,
        };
        use pqvcs_cli_test_support::shared_keys;

        let template =
            RepoTemplate::sharing_keys("config-cache-abort-template", shared_keys(), |ord| {
                init_git(ord, "false");
                init_default_in_process(ord);
            });

        // Case 1: a rebased `files` entry (.git/config) is missing in `to`.
        let missing_file = OrdHarness::sharing_keys("config-cache-missing-file", template.ord());
        copy_dir_linking_objects(&template.ord().work(), &missing_file.work());
        fs::remove_file(missing_file.work().join(".git/config")).unwrap();
        let cache_path = missing_file.work().join(".ord/git/config-cache");
        let before = fs::read(&cache_path).unwrap();
        rebase_config_cache(template.ord(), &missing_file);
        assert_eq!(
            fs::read(&cache_path).unwrap(),
            before,
            "missing rebased file must abort rebase and leave copied cache untouched"
        );

        // Case 2: a previously absent candidate (.gitconfig) now exists in `to`.
        let appeared_candidate =
            OrdHarness::sharing_keys("config-cache-appeared-candidate", template.ord());
        copy_dir_linking_objects(&template.ord().work(), &appeared_candidate.work());
        fs::write(
            appeared_candidate.dir().join(".gitconfig"),
            b"[user]\n\tname = Appeared\n",
        )
        .unwrap();
        let cache_path = appeared_candidate.work().join(".ord/git/config-cache");
        let before = fs::read(&cache_path).unwrap();
        rebase_config_cache(template.ord(), &appeared_candidate);
        assert_eq!(
            fs::read(&cache_path).unwrap(),
            before,
            "candidate appearing must abort rebase and leave copied cache untouched"
        );
        let _env = isolate_git_env(&appeared_candidate);
        assert!(read_cache_valid_at(&appeared_candidate.work())
            .unwrap()
            .is_none());

        // Case 3: template mutates .git/config after writing config-cache.
        let stale_template =
            RepoTemplate::sharing_keys("config-cache-stale-template", shared_keys(), |ord| {
                init_git(ord, "false");
                init_default_in_process(ord);
                pqvcs_cli_test_support::git::append_git_config(
                    ord,
                    "\n[user]\n\tname = Stale Template\n",
                );
            });
        let stale_case = stale_template.instantiate("config-cache-stale-case");
        let _env = isolate_git_env(&stale_case);
        assert!(
            read_cache_valid_at(&stale_case.work()).unwrap().is_none(),
            "stale template cache must not be laundered into a valid case cache"
        );
    }

    #[test]
    fn disk_cached_templates_are_readonly_and_instantiate_with_warm_config_cache() {
        use pqvcs_cli::git::config::read_cache_valid_at;
        use pqvcs_cli_test_support::git::{
            colocated_repo, colocated_with_bare_origin, isolate_git_env, DISABLE_TEMPLATE_CACHE_ENV,
        };

        let cache_disabled = std::env::var_os(DISABLE_TEMPLATE_CACHE_ENV).is_some_and(|raw| {
            let text = raw.to_string_lossy();
            let trimmed = text.trim();
            !trimmed.is_empty() && trimmed != "0"
        });

        let ord = colocated_repo("disk-cache-warm-colocated");
        {
            let _env = isolate_git_env(&ord);
            assert!(
                read_cache_valid_at(&ord.work()).unwrap().is_some(),
                "instantiated disk-cached colocated_repo must hit warm config-cache"
            );
        }

        let (remote_ord, _bare) = colocated_with_bare_origin("disk-cache-warm-origin");
        assert!(
            !remote_ord.dir().join("peer").exists(),
            "colocated_with_bare_origin must not create a peer clone directory"
        );
        {
            let _env = isolate_git_env(&remote_ord);
            assert!(
                read_cache_valid_at(&remote_ord.work()).unwrap().is_some(),
                "instantiated disk-cached colocated_with_bare_origin must hit warm config-cache"
            );
        }

        if !cache_disabled {
            let key_dir = ord.key_dir();
            let cache_entry_root = key_dir
                .parent()
                .expect("template key_dir must live inside cached template root");
            assert!(
                cache_entry_root.join(".ready").is_file(),
                "published disk-cached template must contain a .ready marker: {}",
                cache_entry_root.display()
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let key_mode = fs::metadata(&key_dir).unwrap().permissions().mode() & 0o777;
                assert_eq!(
                    key_mode, 0o500,
                    "cached template device-keys directory must be read-only (0o500)"
                );
                let root_mode =
                    fs::metadata(cache_entry_root).unwrap().permissions().mode() & 0o777;
                assert_eq!(
                    root_mode & 0o222,
                    0,
                    "cached template root must be read-only after publication"
                );
            }
        }
    }

    #[test]
    fn rebase_config_cache_paths_supports_shared_home_directory() {
        use pqvcs_cli::git::config::{
            find_and_read, read_cache, read_cache_valid_at, FoundGitConfig,
        };
        use pqvcs_cli::repo::{LockMode, Repo};
        use pqvcs_cli::test_env::EnvGuard;
        use pqvcs_cli_test_support::fixture::copy_dir_linking_objects;
        use pqvcs_cli_test_support::git::{git_executable, rebase_config_cache_paths};
        use pqvcs_cli_test_support::{init_repo, TestDir};

        let dir = TestDir::new("config-cache-shared-home");
        let home = dir.path().join("home");
        let base = dir.path().join("base");
        let copied = dir.path().join("copied");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&base).unwrap();

        let mut env = EnvGuard::new();
        env.set("HOME", &home);
        env.set("USERPROFILE", &home);
        env.set("XDG_CONFIG_HOME", home.join(".config"));
        env.set("GIT_CONFIG_NOSYSTEM", "1");
        env.set("GIT_ATTR_NOSYSTEM", "1");
        env.set("LC_ALL", "C");
        env.remove("ORD_GIT");

        let mut git_init = std::process::Command::new(git_executable());
        pqvcs_cli::test_env::apply_to_command(&mut git_init);
        let init_out = git_init
            .current_dir(&base)
            .args(["init", "--quiet", "--template=", "--initial-branch=main"])
            .output()
            .unwrap();
        assert!(init_out.status.success(), "{init_out:?}");

        let template_ord = OrdHarness::shared("config-cache-shared-home-ord");
        init_repo(&template_ord);
        copy_dir_linking_objects(&template_ord.work().join(".ord"), &base.join(".ord"));

        {
            let repo = Repo::open(&base, LockMode::Write).unwrap();
            let found = find_and_read(&repo).unwrap();
            assert!(matches!(found, FoundGitConfig::Ready(..)));
        }

        copy_dir_linking_objects(&base, &copied);
        rebase_config_cache_paths(&base, &copied, &home, &home);

        let cache = read_cache(&copied.join(".ord/git/config-cache"))
            .expect("rebased copy should retain a valid config-cache");
        assert_eq!(cache.git_dir, copied.join(".git"));
        assert_eq!(
            cache.home.as_deref(),
            Some(home.as_os_str().as_encoded_bytes())
        );
        assert_eq!(
            cache.userprofile.as_deref(),
            Some(home.as_os_str().as_encoded_bytes())
        );
        assert_eq!(
            cache.xdg_config_home.as_deref(),
            Some(home.join(".config").as_os_str().as_encoded_bytes())
        );

        assert!(
            read_cache_valid_at(&copied).unwrap().is_some(),
            "rebased config-cache with shared home should validate as a warm hit"
        );

        // Missing rebased file must still abort safely and leave the copied cache untouched.
        let broken = dir.path().join("broken");
        copy_dir_linking_objects(&base, &broken);
        fs::remove_file(broken.join(".git/config")).unwrap();
        let broken_cache = broken.join(".ord/git/config-cache");
        let before = fs::read(&broken_cache).unwrap();
        rebase_config_cache_paths(&base, &broken, &home, &home);
        assert_eq!(
            fs::read(&broken_cache).unwrap(),
            before,
            "missing .git/config must abort rebase_config_cache_paths"
        );
    }

    #[test]
    fn rebase_config_cache_paths_rebases_git_probe_executable_paths() {
        use pqvcs_cli::git::config::{read_cache, write_cache};
        use pqvcs_cli_test_support::fixture::copy_dir_linking_objects;
        use pqvcs_cli_test_support::git::{
            init_default_in_process, init_git, rebase_config_cache_paths, GitProbe,
        };

        let base = OrdHarness::shared("config-cache-probe-base");
        init_git(&base, "false");
        let base_probe = GitProbe::new(&base);
        base_probe.init_default_in_process(&base);

        let copied = OrdHarness::shared("config-cache-probe-copied");
        copy_dir_linking_objects(&base.work(), &copied.work());

        let foreign_bin = base
            .dir()
            .join("pqvcs-cli-git-probe-999999-99")
            .join("probe bin");
        let foreign_exe = if cfg!(windows) {
            foreign_bin.join("git.exe")
        } else {
            foreign_bin.join("git")
        };

        let copied_cache_path = copied.work().join(".ord/git/config-cache");
        let mut foreign_cache = read_cache(&copied_cache_path)
            .expect("GitProbe init should populate .ord/git/config-cache");
        foreign_cache.binary.path = foreign_exe.clone();
        foreign_cache.binary.size = 0;
        foreign_cache.binary.mtime_ns = 0;
        foreign_cache.ord_git = Some(foreign_exe.as_os_str().as_encoded_bytes().to_vec());
        let current_path = std::env::var_os("PATH").unwrap();
        let foreign_path = std::env::join_paths(
            std::iter::once(foreign_bin.clone()).chain(std::env::split_paths(&current_path)),
        )
        .unwrap();
        foreign_cache.path = Some(foreign_path.as_encoded_bytes().to_vec());
        write_cache(&copied_cache_path, &foreign_cache).unwrap();

        rebase_config_cache_paths(&base.work(), &copied.work(), base.dir(), copied.dir());

        let rebased = read_cache(&copied_cache_path)
            .expect("rebased probe copy should retain a valid config-cache");
        assert_eq!(rebased.binary.path, base_probe.exe);
        assert_ne!(rebased.binary.size, 0);
        assert_eq!(
            rebased.ord_git.as_deref(),
            Some(base_probe.exe.as_os_str().as_encoded_bytes())
        );
        let expected_path = std::env::join_paths(
            std::iter::once(base_probe.exe.parent().unwrap().to_path_buf())
                .chain(std::env::split_paths(&current_path)),
        )
        .unwrap();
        assert_eq!(
            rebased.path.as_deref(),
            Some(expected_path.as_encoded_bytes())
        );

        let copied_probe = GitProbe::new(&copied);
        copied_probe.status_in_process(&copied);
        assert_eq!(
            copied_probe.starts(),
            "",
            "rebased foreign-PID probe cache must hit warm cache with zero GitProbe starts"
        );

        // Mismatched ORD_GIT vs binary.path must abort without overwriting the cache.
        let mismatched = OrdHarness::shared("config-cache-probe-mismatch");
        copy_dir_linking_objects(&base.work(), &mismatched.work());
        let mismatched_cache_path = mismatched.work().join(".ord/git/config-cache");
        let mut mismatched_cache = read_cache(&mismatched_cache_path).unwrap();
        mismatched_cache.binary.path = foreign_exe;
        mismatched_cache.ord_git = None;
        write_cache(&mismatched_cache_path, &mismatched_cache).unwrap();
        let before_mismatch = fs::read(&mismatched_cache_path).unwrap();
        rebase_config_cache_paths(
            &base.work(),
            &mismatched.work(),
            base.dir(),
            mismatched.dir(),
        );
        assert_eq!(
            fs::read(&mismatched_cache_path).unwrap(),
            before_mismatch,
            "mismatched probe binary.path and ORD_GIT must abort rebase_config_cache_paths"
        );

        // Non-probe caches must keep their original executable fields unchanged.
        let non_probe_base = OrdHarness::shared("config-cache-non-probe-base");
        init_git(&non_probe_base, "false");
        init_default_in_process(&non_probe_base);
        let non_probe_orig = read_cache(&non_probe_base.work().join(".ord/git/config-cache"))
            .expect("non-probe init should populate .ord/git/config-cache");

        let non_probe_copied = OrdHarness::shared("config-cache-non-probe-copied");
        copy_dir_linking_objects(&non_probe_base.work(), &non_probe_copied.work());
        rebase_config_cache_paths(
            &non_probe_base.work(),
            &non_probe_copied.work(),
            non_probe_base.dir(),
            non_probe_copied.dir(),
        );
        let non_probe_rebased = read_cache(&non_probe_copied.work().join(".ord/git/config-cache"))
            .expect("rebased non-probe copy should retain a valid config-cache");
        assert_eq!(
            non_probe_rebased.git_dir,
            non_probe_copied.work().join(".git")
        );
        assert_eq!(non_probe_rebased.binary, non_probe_orig.binary);
        assert_eq!(non_probe_rebased.ord_git, non_probe_orig.ord_git);
        assert_eq!(non_probe_rebased.path, non_probe_orig.path);
    }
}
