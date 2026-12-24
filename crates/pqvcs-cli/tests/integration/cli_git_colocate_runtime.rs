//! Runtime colocation guard and colocated `core.editor` CLI integration tests.

mod tests {
    use std::fs;

    use crate::cli_git_colocate::{git_ok, ok, ord_command};
    use crate::common::git::colocated_with_save_repo;

    #[test]
    fn runtime_commands_refuse_post_colocation_bare_and_worktree_on_fresh_and_cached_reads() {
        let ord = colocated_with_save_repo("runtime-bare-worktree");
        // Warm config-cache for this instantiated worktree before tampering it.
        ok(ord_command(&ord, &["status"]));

        // Cache hit path: tamper config-cache to bare = true without touching .git/config.
        let cache_path = ord.work().join(".ord/git/config-cache");
        let valid_cache = fs::read_to_string(&cache_path).unwrap();
        fs::write(
            &cache_path,
            valid_cache.replacen("bare = false\n", "bare = true\n", 1),
        )
        .unwrap();
        fs::write(ord.work().join("a.txt"), b"two\n").unwrap();
        for args in [&["save", "-m", "cached bare"][..], &["git", "sync"][..]] {
            let out = ord_command(&ord, args).output().unwrap();
            assert!(
                !out.status.success(),
                "ord {args:?} should fail on cached bare = true"
            );
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(stderr.contains("bare"), "ord {args:?}: {stderr}");
        }

        // Fresh read path: restore cache, then set core.bare = true in .git/config.
        fs::write(&cache_path, &valid_cache).unwrap();
        git_ok(&ord, &["config", "core.bare", "true"]);
        for args in [&["save", "-m", "fresh bare"][..], &["git", "sync"][..]] {
            let out = ord_command(&ord, args).output().unwrap();
            assert!(
                !out.status.success(),
                "ord {args:?} should fail on fresh core.bare = true"
            );
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(stderr.contains("bare"), "ord {args:?}: {stderr}");
        }

        // Fresh read path: unset core.bare and set core.worktree.
        git_ok(&ord, &["config", "core.bare", "false"]);
        let elsewhere = ord.dir().join("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        git_ok(
            &ord,
            &["config", "core.worktree", elsewhere.to_str().unwrap()],
        );
        for args in [&["save", "-m", "fresh worktree"][..], &["git", "sync"][..]] {
            let out = ord_command(&ord, args).output().unwrap();
            assert!(
                !out.status.success(),
                "ord {args:?} should fail on fresh core.worktree"
            );
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(stderr.contains("core.worktree"), "ord {args:?}: {stderr}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn runtime_commands_succeed_under_symlinked_parent_directory() {
        use std::os::unix::fs::symlink;

        let ord = colocated_with_save_repo("runtime-symlink-parent");

        let link_work = ord.dir().join("work-link");
        symlink(ord.work(), &link_work).unwrap();

        fs::write(link_work.join("a.txt"), b"two\n").unwrap();
        let mut status_cmd = ord_command(&ord, &["status"]);
        status_cmd.current_dir(&link_work);
        ok(status_cmd);

        let mut save_cmd = ord_command(&ord, &["save", "-m", "via symlink parent"]);
        save_cmd.current_dir(&link_work);
        ok(save_cmd);
    }

    #[cfg(unix)]
    #[test]
    fn save_tty_uses_colocated_git_core_editor_read_only_without_writing_config_cache() {
        use std::os::unix::fs::PermissionsExt;

        use pqvcs_cli::commands::save::{save_with_terminal_for_test, SaveArgs};
        use pqvcs_cli::commands::RunContext;
        use pqvcs_cli::test_env::EnvGuard;
        use pqvcs_keystore::KeyStore;

        use crate::common::OrdHarness;

        let ord = OrdHarness::new("colocate-git-core-editor");
        ok(ord_command(&ord, &["init"]));

        // Remove any config-cache written by `ord init` so we can verify
        // read-only editor lookup does not recreate it on abort.
        let cache_path = ord.work().join(".ord/git/config-cache");
        let _ = fs::remove_file(&cache_path);
        assert!(!cache_path.exists());

        let helper_dir = crate::common::TestDir::new("colocate-git-editor-helper");
        let abort_editor = helper_dir.path().join("git-abort-editor.sh");
        fs::write(&abort_editor, "#!/bin/sh\nexit 1\n").unwrap();
        fs::set_permissions(&abort_editor, fs::Permissions::from_mode(0o755)).unwrap();

        let ok_editor = helper_dir.path().join("git-ok-editor.sh");
        fs::write(
            &ok_editor,
            "#!/bin/sh\nprintf 'from git core.editor\\n' > \"$1\"\n",
        )
        .unwrap();
        fs::set_permissions(&ok_editor, fs::Permissions::from_mode(0o755)).unwrap();

        // Point Git's `core.editor` at the aborting script first.
        git_ok(
            &ord,
            &["config", "core.editor", abort_editor.to_str().unwrap()],
        );
        fs::write(ord.work().join("hello.txt"), b"hi\n").unwrap();
        let oplog_before = fs::read(ord.work().join(".ord/oplog")).unwrap();

        let ctx = RunContext::resolve_from(&ord.work(), &[], None).unwrap();
        let key_store = KeyStore::file(ord.key_dir());
        let args = SaveArgs {
            message: None,
            include: Vec::new(),
            allow_empty: false,
            no_verify: false,
            verbose: false,
            json: false,
            paths: Vec::new(),
        };

        {
            let mut env = EnvGuard::new();
            env.set("ORD_CONFIG_HOME", helper_dir.path().as_os_str());
            env.remove("VISUAL");
            env.remove("EDITOR");
            let err = save_with_terminal_for_test(&args, &ctx, &key_store, true).unwrap_err();
            assert!(err.to_string().contains("aborting"), "{err}");
        }
        assert!(
            !cache_path.exists(),
            "colocated git core.editor lookup must not write config-cache"
        );
        assert_eq!(
            fs::read(ord.work().join(".ord/oplog")).unwrap(),
            oplog_before
        );

        // Now point Git's `core.editor` at the succeeding script and verify it wins over PATH.
        git_ok(
            &ord,
            &["config", "core.editor", ok_editor.to_str().unwrap()],
        );
        {
            let mut env = EnvGuard::new();
            env.set("ORD_CONFIG_HOME", helper_dir.path().as_os_str());
            env.remove("VISUAL");
            env.remove("EDITOR");
            save_with_terminal_for_test(&args, &ctx, &key_store, true).unwrap();
        }
        let log_out = ord_command(&ord, &["log"]).output().unwrap();
        assert!(log_out.status.success());
        let log_text = String::from_utf8_lossy(&log_out.stdout);
        assert!(
            log_text.contains("from git core.editor"),
            "expected git core.editor description in log: {log_text}"
        );
    }
}
