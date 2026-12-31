//! Integration tests for synthetic temporary `GIT_INDEX_FILE` and
//! `ORD_CHANGED_FILES_FILE` across `ord save` modes and `ord apply --save`.

#[cfg(not(windows))]
mod unix_tests {
    use std::fs;
    use std::io::Cursor;
    use std::path::{Path, PathBuf};
    use std::process::Output;

    use pqvcs_cli::commands::save::{save_with_terminal_and_input_for_test, SaveArgs};
    use pqvcs_keystore::KeyStore;

    use pqvcs_cli_test_support::git::{colocated_repo, git, init_git, run_ord_in_process};
    use pqvcs_cli_test_support::{
        ok_output as ok, op_types, stderr, write_work as write, OrdHarness,
    };

    fn write_executable_hook(path: &Path, unix: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, unix).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn native_hook_path(root: &Path) -> PathBuf {
        root.join(".ord").join("hooks").join("pre-save")
    }

    fn git_hook_path(dir: &Path) -> PathBuf {
        dir.join("pre-commit")
    }

    fn run_colocated(ord: &OrdHarness, args: &[&str]) -> Output {
        run_ord_in_process(ord, args)
    }

    fn has_leftover_temp_index(git_dir: &Path) -> bool {
        fs::read_dir(git_dir)
            .unwrap()
            .filter_map(Result::ok)
            .any(|entry| {
                let name = entry.file_name();
                let s = name.to_string_lossy();
                s.starts_with("ord-index.") && (s.ends_with(".tmp") || s.ends_with(".tmp.lock"))
            })
    }

    #[test]
    fn colocated_git_pre_commit_sees_synthetic_index_and_changed_files_across_save_modes() {
        // 1. Unborn HEAD: initial save in a fresh colocated repo.
        let ord = OrdHarness::shared("hook-synth-save-modes");
        init_git(&ord, "false");
        ok(run_colocated(&ord, &["init", "--git"]));
        ok(run_colocated(&ord, &["config", "set", "git_hooks", "true"]));
        ok(run_colocated(
            &ord,
            &["config", "set", "allow_tracked_pre_save_hook", "true"],
        ));
        ok(run_colocated(
            &ord,
            &[
                "config",
                "set",
                "pre_save_hook",
                "cp \"$ORD_CHANGED_FILES_FILE\" \"$ORD_REPO_ROOT/.git/cfg-manifest.txt\"",
            ],
        ));

        write_executable_hook(
            &native_hook_path(&ord.work()),
            "#!/bin/sh\nset -e\ncp \"$ORD_CHANGED_FILES_FILE\" \"$ORD_REPO_ROOT/.git/native-manifest.txt\"\n",
        );
        write_executable_hook(
            &git_hook_path(&ord.work().join(".git").join("hooks")),
            "#!/bin/sh\nset -e\ncp \"$ORD_CHANGED_FILES_FILE\" \"$ORD_REPO_ROOT/.git/git-manifest.txt\"\ngit diff --cached --name-only > \"$ORD_REPO_ROOT/.git/staged-names.txt\"\ngit diff --cached > \"$ORD_REPO_ROOT/.git/staged-diff.txt\"\n",
        );

        let git_dir = ord.work().join(".git");
        write(&ord, "alpha.txt", b"hello unborn\n");
        write(&ord, "remove_me.txt", b"bye soon\n");
        ok(run_colocated(&ord, &["save", "-m", "initial unborn save"]));

        let staged_names = fs::read_to_string(git_dir.join("staged-names.txt")).unwrap();
        assert!(staged_names.contains("alpha.txt\n"), "{staged_names}");
        assert!(staged_names.contains("remove_me.txt\n"), "{staged_names}");
        let staged_diff = fs::read_to_string(git_dir.join("staged-diff.txt")).unwrap();
        assert!(staged_diff.contains("+hello unborn"), "{staged_diff}");
        assert!(
            !has_leftover_temp_index(&git_dir),
            "no leftover temp index files"
        );

        // 2. Full save with added, modified, and deleted files.
        let index_before = fs::read(git_dir.join("index")).unwrap();
        write(&ord, "alpha.txt", b"alpha v2\n");
        write(&ord, "beta.txt", b"beta added\n");
        fs::remove_file(ord.work().join("remove_me.txt")).unwrap();

        // First verify failing hook leaves .git/index untouched and cleans up temp index.
        write_executable_hook(
            &git_hook_path(&git_dir.join("hooks")),
            "#!/bin/sh\ngit diff --cached --name-only > \"$ORD_REPO_ROOT/.git/staged-names.txt\"\nexit 1\n",
        );
        let failed = run_colocated(&ord, &["save", "-m", "blocked full save"]);
        assert_eq!(failed.status.code(), Some(1));
        assert_eq!(
            fs::read(git_dir.join("index")).unwrap(),
            index_before,
            ".git/index must remain identical after failing hook"
        );
        assert!(!has_leftover_temp_index(&git_dir));

        // Restore passing hook and complete full save.
        write_executable_hook(
            &git_hook_path(&git_dir.join("hooks")),
            "#!/bin/sh\nset -e\ncp \"$ORD_CHANGED_FILES_FILE\" \"$ORD_REPO_ROOT/.git/git-manifest.txt\"\ngit diff --cached --name-only > \"$ORD_REPO_ROOT/.git/staged-names.txt\"\ngit diff --cached > \"$ORD_REPO_ROOT/.git/staged-diff.txt\"\n",
        );
        ok(run_colocated(&ord, &["save", "-m", "full save"]));
        let expected_full = "alpha.txt\nbeta.txt\nremove_me.txt\n";
        assert_eq!(
            fs::read_to_string(git_dir.join("staged-names.txt")).unwrap(),
            expected_full
        );
        assert_eq!(
            fs::read_to_string(git_dir.join("native-manifest.txt")).unwrap(),
            expected_full
        );
        assert_eq!(
            fs::read_to_string(git_dir.join("cfg-manifest.txt")).unwrap(),
            expected_full
        );
        assert_eq!(
            fs::read_to_string(git_dir.join("git-manifest.txt")).unwrap(),
            expected_full
        );
        let full_diff = fs::read_to_string(git_dir.join("staged-diff.txt")).unwrap();
        assert!(full_diff.contains("+alpha v2"), "{full_diff}");
        assert!(full_diff.contains("+beta added"), "{full_diff}");
        assert!(full_diff.contains("-bye soon"), "{full_diff}");
        assert!(!has_leftover_temp_index(&git_dir));

        // 3. Partial path save (`ord save -m ... alpha.txt`): must NOT include beta.txt.
        write(&ord, "alpha.txt", b"alpha partial\n");
        write(&ord, "beta.txt", b"beta unselected\n");
        ok(run_colocated(
            &ord,
            &["save", "-m", "partial save", "alpha.txt"],
        ));
        assert_eq!(
            fs::read_to_string(git_dir.join("staged-names.txt")).unwrap(),
            "alpha.txt\n"
        );
        assert_eq!(
            fs::read_to_string(git_dir.join("native-manifest.txt")).unwrap(),
            "alpha.txt\n"
        );
        let partial_diff = fs::read_to_string(git_dir.join("staged-diff.txt")).unwrap();
        assert!(partial_diff.contains("+alpha partial"), "{partial_diff}");
        assert!(!partial_diff.contains("beta unselected"), "{partial_diff}");
        ok(run_colocated(&ord, &["save", "-m", "save remaining beta"]));

        // 4. Patch save (`ord save -p -m ...`): only selected hunk appears in git diff --cached.
        let base: String = (1..=10).map(|i| format!("line {i}\n")).collect();
        write(&ord, "notes.txt", base.as_bytes());
        ok(run_colocated(&ord, &["save", "-m", "add notes"]));

        let edited =
            base.replacen("line 1\n", "LINE ONE\n", 1)
                .replacen("line 10\n", "LINE TEN\n", 1);
        write(&ord, "notes.txt", edited.as_bytes());

        let ctx = ord.run_context();
        let key_store = KeyStore::file(ord.key_dir());
        let patch_args = SaveArgs {
            message: (Some("patch save hunk 1".to_owned())).into(),
            include: Vec::new(),
            allow_empty: false,
            no_verify: false,
            amend: false,
            fixup: None,
            squash: None,
            no_rebase: false,
            verbose: false,
            patch: true,
            dry_run: false,
            paths: Vec::new(),
        };
        let cfg = git(&ord, ["config", "core.hooksPath", ".git/hooks"]);
        assert!(cfg.status.success(), "{cfg:?}");
        let _ = fs::remove_file(git_dir.join("staged-names.txt"));
        let _ = fs::remove_file(git_dir.join("staged-diff.txt"));
        let mut input = Cursor::new(b"y\nn\n".to_vec());
        save_with_terminal_and_input_for_test(&patch_args, &ctx, &key_store, true, &mut input)
            .unwrap();
        assert_eq!(
            fs::read_to_string(git_dir.join("staged-names.txt")).unwrap(),
            "notes.txt\n"
        );
        let patch_diff = fs::read_to_string(git_dir.join("staged-diff.txt")).unwrap();
        assert!(patch_diff.contains("+LINE ONE"), "{patch_diff}");
        assert!(!patch_diff.contains("LINE TEN"), "{patch_diff}");
        assert!(!has_leftover_temp_index(&git_dir));

        // 5. Amend save (`ord save --amend`): remaining hunk (LINE TEN) is staged against HEAD.
        ok(run_colocated(
            &ord,
            &["save", "--amend", "-m", "amended notes"],
        ));
        assert_eq!(
            fs::read_to_string(git_dir.join("staged-names.txt")).unwrap(),
            "notes.txt\n"
        );
        let amend_diff = fs::read_to_string(git_dir.join("staged-diff.txt")).unwrap();
        assert!(amend_diff.contains("+LINE TEN"), "{amend_diff}");
        assert!(!has_leftover_temp_index(&git_dir));
    }

    #[test]
    fn colocated_apply_save_populates_synthetic_index_and_aborts_cleanly_on_hook_failure() {
        let ord = colocated_repo("hook-apply-save-synth");
        ok(run_colocated(&ord, &["config", "set", "git_hooks", "true"]));
        write(&ord, "file.txt", b"line one\nline two\n");
        ok(run_colocated(&ord, &["save", "-m", "baseline"]));

        let patch_path = ord.dir().join("change.patch");
        let patch_body = concat!(
            "diff --git a/file.txt b/file.txt\n",
            "--- a/file.txt\n",
            "+++ b/file.txt\n",
            "@@ -1,2 +1,2 @@\n",
            " line one\n",
            "-line two\n",
            "+line TWO patched\n",
            "diff --git a/added.txt b/added.txt\n",
            "new file mode 100644\n",
            "--- /dev/null\n",
            "+++ b/added.txt\n",
            "@@ -0,0 +1 @@\n",
            "+hello from patch\n",
        );
        fs::write(&patch_path, patch_body).unwrap();

        let git_dir = ord.work().join(".git");
        let index_before = fs::read(git_dir.join("index")).unwrap();
        let ops_before = op_types(&ord);

        // 1. Failing hook observes patched diff and leaves working tree & op log untouched.
        write_executable_hook(
            &git_hook_path(&git_dir.join("hooks")),
            "#!/bin/sh\ncp \"$ORD_CHANGED_FILES_FILE\" \"$ORD_REPO_ROOT/.git/apply-manifest.txt\"\ngit diff --cached --name-only > \"$ORD_REPO_ROOT/.git/apply-staged-names.txt\"\ngit diff --cached > \"$ORD_REPO_ROOT/.git/apply-staged-diff.txt\"\necho apply-hook-blocked >&2\nexit 1\n",
        );
        let patch_str = patch_path.to_str().unwrap();
        let blocked = run_colocated(&ord, &["apply", "--save", "-m", "patched save", patch_str]);
        assert_eq!(
            blocked.status.code(),
            Some(1),
            "stderr: {}",
            stderr(&blocked)
        );
        assert_eq!(
            fs::read_to_string(git_dir.join("apply-manifest.txt")).unwrap(),
            "added.txt\nfile.txt\n"
        );
        assert_eq!(
            fs::read_to_string(git_dir.join("apply-staged-names.txt")).unwrap(),
            "added.txt\nfile.txt\n"
        );
        let staged_diff = fs::read_to_string(git_dir.join("apply-staged-diff.txt")).unwrap();
        assert!(staged_diff.contains("+line TWO patched"), "{staged_diff}");
        assert!(staged_diff.contains("+hello from patch"), "{staged_diff}");

        // Working tree, .git/index, and op log must be unchanged on hook failure.
        assert_eq!(
            fs::read_to_string(ord.work().join("file.txt")).unwrap(),
            "line one\nline two\n"
        );
        assert!(!ord.work().join("added.txt").exists());
        assert_eq!(op_types(&ord), ops_before);
        assert_eq!(fs::read(git_dir.join("index")).unwrap(), index_before);
        assert!(!has_leftover_temp_index(&git_dir));

        // 2. Passing hook allows `ord apply --save` to succeed.
        write_executable_hook(
            &git_hook_path(&git_dir.join("hooks")),
            "#!/bin/sh\nset -e\ngit diff --cached --name-only > \"$ORD_REPO_ROOT/.git/apply-staged-names.txt\"\n",
        );
        ok(run_colocated(
            &ord,
            &["apply", "--save", "-m", "patched save ok", patch_str],
        ));
        assert_eq!(
            fs::read_to_string(ord.work().join("file.txt")).unwrap(),
            "line one\nline TWO patched\n"
        );
        assert_eq!(
            fs::read_to_string(ord.work().join("added.txt")).unwrap(),
            "hello from patch\n"
        );
        assert!(!has_leftover_temp_index(&git_dir));
    }

    #[test]
    fn colocated_save_activates_githooks_pre_commit_scope_detection() {
        let ord = colocated_repo("hook-githooks-scope");
        ok(run_colocated(
            &ord,
            &["config", "set", "git_pre_commit_hook", "true"],
        ));

        let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let ci_scope = workspace_root.join("scripts").join("ci-scope.sh");
        assert!(ci_scope.is_file(), "expected {}", ci_scope.display());

        // Mirror `.githooks/pre-commit:L265-L280` scope classification on `git diff --cached`.
        let custom_hooks = ord.work().join(".githooks");
        let hook_script = format!(
            "#!/bin/sh\nset -eu\nstaged_files=\"$(git diff --cached --name-only --no-renames --diff-filter=ACMRD)\"\nprintf '%s\\n' \"$staged_files\" > \"$ORD_REPO_ROOT/.git/scope-staged.txt\"\nprintf '%s\\n' \"$staged_files\" | bash '{}' --classify-stdin > \"$ORD_REPO_ROOT/.git/scope-out.txt\"\n",
            ci_scope.display()
        );
        write_executable_hook(&git_hook_path(&custom_hooks), &hook_script);
        let cfg = git(&ord, ["config", "core.hooksPath", ".githooks"]);
        assert!(cfg.status.success(), "{cfg:?}");

        write(&ord, "crates/pqvcs-cli-git/src/lib.rs", b"// change\n");
        ok(run_colocated(&ord, &["save", "-m", "trigger rust scope"]));

        let git_dir = ord.work().join(".git");
        let staged = fs::read_to_string(git_dir.join("scope-staged.txt")).unwrap();
        assert!(
            staged.contains("crates/pqvcs-cli-git/src/lib.rs"),
            "{staged}"
        );
        let scope_out = fs::read_to_string(git_dir.join("scope-out.txt")).unwrap();
        assert!(scope_out.contains("rust=true"), "{scope_out}");
        assert!(scope_out.contains("rust_compile=true"), "{scope_out}");
        assert!(!has_leftover_temp_index(&git_dir));
    }
}
