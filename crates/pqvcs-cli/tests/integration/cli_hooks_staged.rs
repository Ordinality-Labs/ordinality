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

    use crate::in_process_runner::{run_ord_in_process, OrdHarnessInProcessExt};
    use pqvcs_cli_test_support::git::{
        append_git_config, colocated_hooks_saved, colocated_hooks_unborn, colocated_repo, git,
    };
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

    const PASSING_GIT_PRE_COMMIT_HOOK: &str = "#!/bin/sh\nset -e\nwhile IFS= read -r l || [ -n \"$l\" ]; do printf '%s\\n' \"$l\"; done < \"$ORD_CHANGED_FILES_FILE\" > \"$ORD_REPO_ROOT/.git/git-manifest.txt\"\ngit diff --cached --name-only > \"$ORD_REPO_ROOT/.git/staged-names.txt\"\ngit diff --cached > \"$ORD_REPO_ROOT/.git/staged-diff.txt\"\n";

    #[test]
    fn colocated_git_pre_commit_unborn_head_save() {
        let ord = colocated_hooks_unborn("hook-synth-unborn");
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
    }

    #[test]
    fn colocated_git_pre_commit_full_save_and_failing_hook_rollback() {
        let ord = colocated_hooks_saved("hook-synth-full-save");
        let git_dir = ord.work().join(".git");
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
            PASSING_GIT_PRE_COMMIT_HOOK,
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
    }

    #[test]
    fn colocated_git_pre_commit_partial_path_save() {
        let ord = colocated_hooks_saved("hook-synth-partial-save");
        let git_dir = ord.work().join(".git");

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
        assert!(!has_leftover_temp_index(&git_dir));
    }

    #[test]
    fn colocated_git_pre_commit_patch_save() {
        let ord = colocated_hooks_saved("hook-synth-patch-save");
        let git_dir = ord.work().join(".git");
        let base: String = (1..=10).map(|i| format!("line {i}\n")).collect();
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
        append_git_config(&ord, "\n[core]\n\thooksPath = .git/hooks\n");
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
    }

    #[test]
    fn colocated_git_pre_commit_amend_save() {
        let ord = colocated_hooks_saved("hook-synth-amend-save");
        let git_dir = ord.work().join(".git");
        let base: String = (1..=10).map(|i| format!("line {i}\n")).collect();
        let with_line_one = base.replacen("line 1\n", "LINE ONE\n", 1);
        write(&ord, "notes.txt", with_line_one.as_bytes());
        ok(run_colocated(&ord, &["save", "-m", "save hunk 1"]));

        let with_both = with_line_one.replacen("line 10\n", "LINE TEN\n", 1);
        write(&ord, "notes.txt", with_both.as_bytes());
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

    fn write_logging_git_wrapper(dir: &Path, log_file: &Path) -> PathBuf {
        let real_git_exe =
            pqvcs_cli_git::git::binary::selected_executable().expect("real git binary on PATH");
        let wrapper = dir.join("git-spawn-logger.sh");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexec '{}' \"$@\"\n",
            log_file.display(),
            real_git_exe.display()
        );
        write_executable_hook(&wrapper, &script);
        wrapper
    }

    fn count_logged_spawns(log_file: &Path) -> Vec<String> {
        fs::read_to_string(log_file)
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn has_symlink_component(path: &Path) -> bool {
        path.ancestors().any(|ancestor| {
            !ancestor.as_os_str().is_empty()
                && fs::symlink_metadata(ancestor)
                    .map(|m| m.file_type().is_symlink())
                    .unwrap_or(false)
        })
    }

    #[test]
    fn warm_save_with_bridged_pre_commit_spawns_zero_git_subprocesses_across_hooks_paths() {
        let ord = colocated_repo("hook-zero-spawn-save");
        ok(run_colocated(&ord, &["config", "set", "git_hooks", "true"]));
        write(&ord, "seed.txt", b"seed\n");
        ok(run_colocated(&ord, &["save", "-m", "seed"]));

        // Canonicalize the temp root so external hooks paths (`~/...`,
        // `%(prefix)/...`, `~user/...`) do not traverse OS temp symlinks such
        // as macOS `/var -> /private/var`, which hook symlink validation
        // intentionally refuses for hooks outside the repository root.
        let canon_dir = fs::canonicalize(ord.dir()).unwrap();
        let log_file = canon_dir.join("ord-git-spawns.log");
        let wrapper = write_logging_git_wrapper(&canon_dir, &log_file);
        let work = ord.work().to_path_buf();
        let git_dir = work.join(".git");
        let hook_script = "#!/bin/sh\nset -e\ngit diff --cached --name-only > \"$ORD_REPO_ROOT/.git/last-staged.txt\"\n";

        let fake_home = canon_dir.join("home");
        fs::create_dir_all(&fake_home).unwrap();
        let run_with_wrapper = |args: &[&str]| {
            ok(ord.run_in_process_with_env(
                &work,
                args.iter().copied(),
                &[
                    ("ORD_GIT", Some(wrapper.as_os_str())),
                    ("HOME", Some(fake_home.as_os_str())),
                ],
            ))
        };

        // Helper to test one hooksPath configuration: warm cache, clear log, save again, assert 0 git spawns.
        let check_case = |label: &str, hooks_path_cfg: Option<&str>, hook_dir: &Path| {
            write_executable_hook(&git_hook_path(hook_dir), hook_script);
            match hooks_path_cfg {
                Some(val) => {
                    assert!(git(&ord, ["config", "core.hooksPath", val])
                        .status
                        .success());
                }
                None => {
                    let _ = git(&ord, ["config", "--unset", "core.hooksPath"]);
                }
            }

            // Warm config-cache with the wrapper active.
            write(&ord, "counter.txt", format!("warm-{label}\n").as_bytes());
            run_with_wrapper(&["save", "-m", &format!("warm {label}")]);

            // Now measure a warm save: Ordinality itself must spawn 0 git subprocesses.
            let _ = fs::remove_file(&log_file);
            let _ = fs::remove_file(git_dir.join("last-staged.txt"));
            write(&ord, "counter.txt", format!("hot-{label}\n").as_bytes());
            run_with_wrapper(&["save", "-m", &format!("hot {label}")]);

            let staged = fs::read_to_string(git_dir.join("last-staged.txt")).unwrap();
            assert_eq!(
                staged, "counter.txt\n",
                "hook did not see staged diff for {label}"
            );
            let spawns = count_logged_spawns(&log_file);
            assert!(
                spawns.is_empty(),
                "expected 0 git subprocesses on warm save for {label}, got {spawns:?}"
            );
            assert!(!has_leftover_temp_index(&git_dir));
        };

        // 1. Default `.git/hooks`
        check_case("default", None, &git_dir.join("hooks"));

        // 2. Relative `.githooks`
        check_case("relative", Some(".githooks"), &work.join(".githooks"));

        // 3. `~/my-hooks` (uses isolated canonical HOME)
        let home_hooks = fake_home.join("my-hooks");
        check_case("tilde-home", Some("~/my-hooks"), &home_hooks);

        // 4. `%(prefix)/...` pointing to a canonical temp hooks directory via `%(prefix)/../../../..`
        let prefix_hooks = canon_dir.join("prefix-hooks");
        let prefix_val = format!(
            "%(prefix)/../../../../../../../../../../../..{}",
            prefix_hooks.display()
        );
        if git(&ord, ["config", "core.hooksPath", "%(prefix)/"])
            .status
            .success()
        {
            let expanded = git(&ord, ["config", "--path", "--get", "core.hooksPath"]);
            if expanded.status.success() {
                let expanded_prefix =
                    PathBuf::from(String::from_utf8_lossy(&expanded.stdout).trim());
                if !has_symlink_component(&expanded_prefix) {
                    check_case("prefix", Some(&prefix_val), &prefix_hooks);
                }
            }
        }

        // 5. `~<current_user>/...` when the current OS user's real home has no symlink ancestors
        if let Ok(user) = std::env::var("USER")
            && !user.is_empty()
        {
            // Probe where Git expands `~<user>/` (independent of $HOME).
            let set_out = git(
                &ord,
                [
                    "config",
                    "core.hooksPath",
                    &format!("~{user}/.ord-test-nonexistent"),
                ],
            );
            if set_out.status.success() {
                let expanded = git(&ord, ["config", "--path", "--get", "core.hooksPath"]);
                if expanded.status.success() {
                    let expanded_str = String::from_utf8_lossy(&expanded.stdout).trim().to_owned();
                    let expanded_path = PathBuf::from(&expanded_str);
                    if let Some(real_home) = expanded_path.parent()
                        && !has_symlink_component(real_home)
                    {
                        let tilde_user_hooks = canon_dir.join("tilde-user-hooks");
                        let rel = format!(
                            "../../../../../../../../../../../..{}",
                            tilde_user_hooks.display()
                        );
                        let tilde_user_val = format!("~{user}/{rel}");
                        check_case("tilde-user", Some(&tilde_user_val), &tilde_user_hooks);
                    }
                }
            }
        }
    }

    #[test]
    fn interpolated_hooks_path_without_hooks_spawns_zero_warm_and_reuses_cold() {
        let ord = colocated_repo("hook-interp-no-hooks");
        ok(run_colocated(&ord, &["config", "set", "git_hooks", "true"]));
        assert!(git(
            &ord,
            [
                "config",
                "core.hooksPath",
                "%(prefix)/ord-nonexistent-hooks"
            ]
        )
        .status
        .success());

        let log_file = ord.dir().join("ord-git-spawns.log");
        let wrapper = write_logging_git_wrapper(ord.dir(), &log_file);
        let work = ord.work().to_path_buf();

        // Warm config-cache with wrapper.
        write(&ord, "a.txt", b"v1\n");
        ok(ord.run_in_process_with_env(
            &work,
            ["save", "-m", "warm"],
            &[("ORD_GIT", Some(wrapper.as_os_str()))],
        ));

        // 1. Warm save with git_hooks=true and no hooks spawns 0 git processes.
        let _ = fs::remove_file(&log_file);
        write(&ord, "a.txt", b"v2\n");
        ok(ord.run_in_process_with_env(
            &work,
            ["save", "-m", "hot no-hooks"],
            &[("ORD_GIT", Some(wrapper.as_os_str()))],
        ));
        let warm_spawns = count_logged_spawns(&log_file);
        assert!(
            warm_spawns.is_empty(),
            "expected 0 git spawns on warm save with interpolated core.hooksPath and no hooks, got {warm_spawns:?}"
        );

        // 2. Cold cache with interpolated `%(prefix)/...` resolves core.hooksPath at most once
        //    across config-cache population and all 3 hook stages.
        let _ = fs::remove_file(work.join(".ord").join("git").join("config-cache"));
        let _ = fs::remove_file(&log_file);
        write(&ord, "a.txt", b"v3\n");
        ok(ord.run_in_process_with_env(
            &work,
            ["save", "-m", "cold interpolated"],
            &[("ORD_GIT", Some(wrapper.as_os_str()))],
        ));
        let cold_spawns = count_logged_spawns(&log_file);
        let hooks_path_spawns = cold_spawns
            .iter()
            .filter(|line| line.contains("--get core.hooksPath"))
            .count();
        assert!(
            hooks_path_spawns <= 1,
            "expected at most 1 core.hooksPath resolution on cold save across all 3 hook stages, got {cold_spawns:?}"
        );
    }

    #[test]
    fn apply_save_and_git_push_reuse_cached_hooks_path() {
        let ord = colocated_repo("hook-apply-push-cache");
        ok(run_colocated(&ord, &["config", "set", "git_hooks", "true"]));
        write(&ord, "file.txt", b"line one\nline two\n");
        ok(run_colocated(&ord, &["save", "-m", "baseline"]));

        let log_file = ord.dir().join("ord-git-spawns.log");
        let wrapper = write_logging_git_wrapper(ord.dir(), &log_file);
        let work = ord.work().to_path_buf();

        // Warm config-cache with wrapper and relative core.hooksPath.
        let hooks_dir = work.join(".githooks");
        write_executable_hook(
            &git_hook_path(&hooks_dir),
            "#!/bin/sh\nset -e\ngit diff --cached --name-only > \"$ORD_REPO_ROOT/.git/apply-warm.txt\"\n",
        );
        assert!(git(&ord, ["config", "core.hooksPath", ".githooks"])
            .status
            .success());
        write(&ord, "warm.txt", b"warm\n");
        ok(ord.run_in_process_with_env(
            &work,
            ["save", "-m", "warm"],
            &[("ORD_GIT", Some(wrapper.as_os_str()))],
        ));

        // 1. Warm `ord apply --save` spawns 0 git subprocesses.
        let patch_path = ord.dir().join("warm.patch");
        fs::write(
            &patch_path,
            concat!(
                "diff --git a/file.txt b/file.txt\n",
                "--- a/file.txt\n",
                "+++ b/file.txt\n",
                "@@ -1,2 +1,2 @@\n",
                " line one\n",
                "-line two\n",
                "+line two warm\n",
            ),
        )
        .unwrap();
        let _ = fs::remove_file(&log_file);
        ok(ord.run_in_process_with_env(
            &work,
            [
                "apply",
                "--save",
                "-m",
                "warm apply",
                patch_path.to_str().unwrap(),
            ],
            &[("ORD_GIT", Some(wrapper.as_os_str()))],
        ));
        let apply_warm_spawns = count_logged_spawns(&log_file);
        assert!(
            apply_warm_spawns.is_empty(),
            "expected 0 git spawns on warm `ord apply --save`, got {apply_warm_spawns:?}"
        );

        // 2. Cold `ord apply --save` resolves core.hooksPath at most once across hook stages.
        let patch_path_2 = ord.dir().join("cold.patch");
        fs::write(
            &patch_path_2,
            concat!(
                "diff --git a/file.txt b/file.txt\n",
                "--- a/file.txt\n",
                "+++ b/file.txt\n",
                "@@ -1,2 +1,2 @@\n",
                " line one\n",
                "-line two warm\n",
                "+line two cold\n",
            ),
        )
        .unwrap();
        let _ = fs::remove_file(work.join(".ord").join("git").join("config-cache"));
        let _ = fs::remove_file(&log_file);
        ok(ord.run_in_process_with_env(
            &work,
            [
                "apply",
                "--save",
                "-m",
                "cold apply",
                patch_path_2.to_str().unwrap(),
            ],
            &[("ORD_GIT", Some(wrapper.as_os_str()))],
        ));
        let apply_cold_spawns = count_logged_spawns(&log_file);
        let apply_hooks_path_spawns = apply_cold_spawns
            .iter()
            .filter(|line| line.contains("--get core.hooksPath"))
            .count();
        assert!(
            apply_hooks_path_spawns <= 1,
            "expected at most 1 core.hooksPath lookup on cold `ord apply --save`, got {apply_cold_spawns:?}"
        );

        // 3. `ord git push` on warm cache does not call `git config --path --get core.hooksPath`.
        let bare = ord.dir().join("remote.git");
        fs::create_dir_all(&bare).unwrap();
        assert!(std::process::Command::new("git")
            .current_dir(&bare)
            .args(["init", "--bare", "--quiet"])
            .status()
            .unwrap()
            .success());
        assert!(
            git(&ord, ["remote", "add", "origin", bare.to_str().unwrap()])
                .status
                .success()
        );
        // Warm config-cache after adding remote.
        ok(ord.run_in_process_with_env(
            &work,
            ["status"],
            &[("ORD_GIT", Some(wrapper.as_os_str()))],
        ));
        let _ = fs::remove_file(&log_file);
        ok(ord.run_in_process_with_env(
            &work,
            ["git", "push", "origin", "HEAD"],
            &[("ORD_GIT", Some(wrapper.as_os_str()))],
        ));
        let push_spawns = count_logged_spawns(&log_file);
        let push_hooks_path_spawns = push_spawns
            .iter()
            .filter(|line| line.contains("--get core.hooksPath"))
            .count();
        assert_eq!(
            push_hooks_path_spawns, 0,
            "expected 0 core.hooksPath lookups on warm `ord git push`, got {push_spawns:?}"
        );
    }
}
