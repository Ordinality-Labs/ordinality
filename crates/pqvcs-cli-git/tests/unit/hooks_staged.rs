//! Unit tests for `PreSaveChanges`, `ORD_CHANGED_FILES_FILE`, and synthetic
//! temporary `GIT_INDEX_FILE` generation and RAII cleanup.

#[cfg(not(windows))]
mod unix_tests {
    use std::fs;
    use std::path::Path;

    use pqvcs_cli_core::error::CliError;
    use pqvcs_cli_core::repo::{
        Config, DEFAULT_GIT_PROVENANCE_TRAILERS, DEFAULT_HOOK_TIMEOUT_SECONDS,
        DEFAULT_MAX_NEW_FILE_SIZE,
    };
    use pqvcs_cli_git::git::binary::test_support::{isolate_git_env, real_git, EnvGuard, TestDir};
    use pqvcs_cli_git::hooks::{
        run_pre_save_with_changes, PreSaveChanges, SignerKind, StagedEntryUpdate,
    };
    use pqvcs_kernel::crypto::keys::Profile;
    use pqvcs_kernel::hash::HashAlgorithm;

    fn sample_config() -> Config {
        Config {
            format: 1,
            repository: [0x11; 16],
            hash: HashAlgorithm::Sha384,
            profile: Profile::Default,
            case_insensitive: false,
            normalization: pqvcs_cli_core::wc::portable::Normalization::None,
            max_new_file_size: DEFAULT_MAX_NEW_FILE_SIZE,
            git_provenance_trailers: DEFAULT_GIT_PROVENANCE_TRAILERS,
            mergetool: None,
            pre_save_hook: None,
            commit_msg_hook: None,
            post_save_hook: None,
            pre_push_hook: None,
            allow_tracked_pre_save_hook: false,
            allow_tracked_hooks: false,
            git_pre_commit_hook: false,
            git_hooks: false,
            git_pre_push_hook: false,
            hook_timeout_seconds: DEFAULT_HOOK_TIMEOUT_SECONDS,
            lock_timeout_ms: None,
            auto_pack_loose_objects: pqvcs_cli_core::repo::DEFAULT_AUTO_PACK_LOOSE_OBJECTS,
            auto_pack_loose_bytes: pqvcs_cli_core::repo::DEFAULT_AUTO_PACK_LOOSE_BYTES,
        }
    }

    fn write_hook(path: &Path, script: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, script).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn pre_save_exports_changed_files_manifest_and_synthetic_git_index_and_cleans_up() {
        let dir = TestDir::new("hook-synthetic-index-unit");
        let root = dir.path().join("repo");
        fs::create_dir_all(&root).unwrap();

        let mut env = EnvGuard::new();
        isolate_git_env(&mut env, dir.path());

        let run_git = |args: &[&str]| {
            let out = real_git(&root, args);
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run_git(&["init", "-b", "main"]);
        run_git(&["config", "user.name", "Test"]);
        run_git(&["config", "user.email", "test@example.com"]);
        fs::write(root.join("keep.txt"), "old-keep\n").unwrap();
        fs::write(root.join("drop.txt"), "remove-me\n").unwrap();
        run_git(&["add", "keep.txt", "drop.txt"]);
        run_git(&["commit", "-m", "init"]);

        let index_before = fs::read(root.join(".git").join("index")).unwrap();
        env.set("GIT_INDEX_FILE", "/tmp/caller-hijack-index");

        // Native hook checks ORD_CHANGED_FILES_FILE and verifies caller GIT_INDEX_FILE is scrubbed.
        write_hook(
            &root.join(".ord").join("hooks").join("pre-save"),
            "#!/bin/sh\nset -e\ncp \"$ORD_CHANGED_FILES_FILE\" native-files.txt\nprintf '%s' \"${GIT_INDEX_FILE:-absent}\" > native-index-env.txt\n",
        );

        // Bridged Git pre-commit inspects git diff --cached and ORD_CHANGED_FILES_FILE.
        write_hook(
            &root.join(".git").join("hooks").join("pre-commit"),
            "#!/bin/sh\nset -e\ncp \"$ORD_CHANGED_FILES_FILE\" git-files.txt\nprintf '%s' \"$GIT_INDEX_FILE\" > git-index-path.txt\ngit diff --cached --name-only > git-staged-names.txt\ngit diff --cached > git-staged-diff.txt\n",
        );

        let mut cfg = sample_config();
        cfg.allow_tracked_pre_save_hook = true;
        cfg.pre_save_hook = Some("cp \"$ORD_CHANGED_FILES_FILE\" cfg-files.txt".to_owned());
        cfg.git_pre_commit_hook = true;

        let changes = PreSaveChanges {
            changed_paths: vec![
                b"added.txt".to_vec(),
                b"drop.txt".to_vec(),
                b"keep.txt".to_vec(),
            ],
            staged_updates: vec![
                StagedEntryUpdate::Blob {
                    path: b"added.txt".to_vec(),
                    mode: 0o100644,
                    content: b"brand-new\n".to_vec(),
                },
                StagedEntryUpdate::Blob {
                    path: b"keep.txt".to_vec(),
                    mode: 0o100644,
                    content: b"updated-keep\n".to_vec(),
                },
                StagedEntryUpdate::Delete {
                    path: b"drop.txt".to_vec(),
                },
            ],
        };

        run_pre_save_with_changes(&root, &cfg, true, SignerKind::Device, Some(&changes)).unwrap();

        let expected_manifest = "added.txt\ndrop.txt\nkeep.txt\n";
        assert_eq!(
            fs::read_to_string(root.join("native-files.txt")).unwrap(),
            expected_manifest
        );
        assert_eq!(
            fs::read_to_string(root.join("cfg-files.txt")).unwrap(),
            expected_manifest
        );
        assert_eq!(
            fs::read_to_string(root.join("git-files.txt")).unwrap(),
            expected_manifest
        );
        assert_eq!(
            fs::read_to_string(root.join("native-index-env.txt")).unwrap(),
            "absent"
        );

        let staged_names = fs::read_to_string(root.join("git-staged-names.txt")).unwrap();
        assert_eq!(staged_names, "added.txt\ndrop.txt\nkeep.txt\n");
        let staged_diff = fs::read_to_string(root.join("git-staged-diff.txt")).unwrap();
        assert!(staged_diff.contains("+brand-new"), "{staged_diff}");
        assert!(staged_diff.contains("+updated-keep"), "{staged_diff}");
        assert!(staged_diff.contains("-remove-me"), "{staged_diff}");

        // Real .git/index must be untouched, and temporary index must be removed.
        assert_eq!(
            fs::read(root.join(".git").join("index")).unwrap(),
            index_before
        );
        let recorded_temp_index = fs::read_to_string(root.join("git-index-path.txt")).unwrap();
        assert!(
            !Path::new(&recorded_temp_index).exists(),
            "temporary index {recorded_temp_index} should be removed on drop"
        );

        // Failing hook still cleans up temporary index and manifest.
        write_hook(
            &root.join(".git").join("hooks").join("pre-commit"),
            "#!/bin/sh\nprintf '%s' \"$GIT_INDEX_FILE\" > fail-index-path.txt\nprintf '%s' \"$ORD_CHANGED_FILES_FILE\" > fail-manifest-path.txt\nexit 1\n",
        );
        let err = run_pre_save_with_changes(&root, &cfg, true, SignerKind::Device, Some(&changes))
            .unwrap_err();
        assert!(matches!(err, CliError::HookFailed { .. }), "{err:?}");
        let fail_index = fs::read_to_string(root.join("fail-index-path.txt")).unwrap();
        let fail_manifest = fs::read_to_string(root.join("fail-manifest-path.txt")).unwrap();
        assert!(
            !Path::new(&fail_index).exists(),
            "temp index leaked on failure"
        );
        assert!(
            !Path::new(&fail_manifest).exists(),
            "manifest leaked on failure"
        );
        assert_eq!(
            fs::read(root.join(".git").join("index")).unwrap(),
            index_before
        );
    }
}
