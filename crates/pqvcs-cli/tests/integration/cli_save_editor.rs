//! CLI integration tests for interactive `ord save` draft persistence and
//! enriched editor templates.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;
use std::os::unix::fs::PermissionsExt;

use pqvcs_cli::commands::save::{save_with_terminal_for_test, SaveArgs};
use pqvcs_cli::test_env::EnvGuard;
use pqvcs_keystore::KeyStore;

use super::cli_save::saved_description_and_child;
use pqvcs_cli_test_support::{
    init_repo_with_snapshot as init_repo, ok_output as ok, write_work as write, OrdHarness, TestDir,
};

#[test]
fn save_tty_persists_last_editmsg_on_hook_failure_and_cleans_up_on_success() {
    let ord = OrdHarness::shared_executable("save-tty-draft-persist");
    init_repo(&ord);
    write(&ord, "work.txt", b"hello\n");

    let helper_dir = TestDir::new("save-draft-helpers");
    let ok_editor = helper_dir.path().join("ok-editor.sh");
    fs::write(
        &ok_editor,
        "#!/bin/sh\nprintf 'important draft message\\n' > \"$1\"\n",
    )
    .unwrap();
    fs::set_permissions(&ok_editor, fs::Permissions::from_mode(0o755)).unwrap();

    let empty_editor = helper_dir.path().join("empty-editor.sh");
    fs::write(
        &empty_editor,
        "#!/bin/sh\nprintf '# only comments\\n' > \"$1\"\n",
    )
    .unwrap();
    fs::set_permissions(&empty_editor, fs::Permissions::from_mode(0o755)).unwrap();

    let fail_editor = helper_dir.path().join("fail-editor.sh");
    fs::write(&fail_editor, "#!/bin/sh\nexit 1\n").unwrap();
    fs::set_permissions(&fail_editor, fs::Permissions::from_mode(0o755)).unwrap();

    // Configure a failing pre-save hook.
    ok(ord.run_in_process(["config", "set", "pre_save_hook", "exit 1"]));

    let ctx = ord.run_context();
    let key_store = KeyStore::file(ord.key_dir());
    let args = SaveArgs {
        message: Default::default(),
        include: Vec::new(),
        allow_empty: false,
        no_verify: false,
        amend: false,
        fixup: None,
        squash: None,
        no_rebase: false,
        verbose: false,
        patch: false,
        dry_run: false,
        paths: Vec::new(),
    };
    let draft_path = ord.work().join(".ord/LAST_EDITMSG");

    // 1. Failing pre-save hook keeps `.ord/LAST_EDITMSG` with private permissions.
    {
        let mut env = EnvGuard::new();
        env.remove("VISUAL");
        env.set("EDITOR", ok_editor.as_os_str());
        let err = save_with_terminal_for_test(&args, &ctx, &key_store, true).unwrap_err();
        assert!(err.to_string().contains("hook"), "{err}");
    }
    assert_eq!(
        fs::read_to_string(&draft_path).unwrap(),
        "important draft message"
    );
    let mode = fs::metadata(&draft_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // 2. Empty or editor-aborted sessions must not overwrite `.ord/LAST_EDITMSG`.
    for editor in [&empty_editor, &fail_editor] {
        let mut env = EnvGuard::new();
        env.remove("VISUAL");
        env.set("EDITOR", editor.as_os_str());
        assert!(save_with_terminal_for_test(&args, &ctx, &key_store, true).is_err());
        assert_eq!(
            fs::read_to_string(&draft_path).unwrap(),
            "important draft message"
        );
    }

    // 3. Once the hook passes and save succeeds, `.ord/LAST_EDITMSG` is removed.
    ok(ord.run_in_process(["config", "set", "pre_save_hook", "exit 0"]));
    {
        let mut env = EnvGuard::new();
        env.remove("VISUAL");
        env.set("EDITOR", ok_editor.as_os_str());
        save_with_terminal_for_test(&args, &ctx, &key_store, true).unwrap();
    }
    assert!(
        !draft_path.exists(),
        ".ord/LAST_EDITMSG must be removed after a successful save"
    );
    let (described, _, _) = saved_description_and_child(&ord);
    assert_eq!(described.description, b"important draft message");
}

#[test]
fn save_tty_verbose_template_includes_headers_and_strips_scissor_diff() {
    let ord = OrdHarness::shared_executable("save-tty-verbose");
    init_repo(&ord);
    write(&ord, "note.txt", b"line 1\n");
    ok(ord.run_in_process(["save", "-m", "initial commit"]));

    write(&ord, "note.txt", b"line 1\nline 2\n");
    write(&ord, "bin.dat", &[0x00, 0x01, 0x02, 0xff]);

    let helper_dir = TestDir::new("save-verbose-helpers");
    let template_dump = helper_dir.path().join("template.txt");
    let prepend_editor = helper_dir.path().join("prepend-editor.sh");
    fs::write(
        &prepend_editor,
        format!(
            "#!/bin/sh\nset -e\n\
             cp \"$1\" '{}'\n\
             tmp=\"$1.new\"\n\
             printf 'Save with verbose diff\\n\\n' > \"$tmp\"\n\
             cat \"$1\" >> \"$tmp\"\n\
             mv \"$tmp\" \"$1\"\n",
            template_dump.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&prepend_editor, fs::Permissions::from_mode(0o755)).unwrap();

    let ctx = ord.run_context();
    let key_store = KeyStore::file(ord.key_dir());
    let args = SaveArgs {
        message: Default::default(),
        include: Vec::new(),
        allow_empty: false,
        no_verify: false,
        amend: false,
        fixup: None,
        squash: None,
        no_rebase: false,
        verbose: true,
        patch: false,
        dry_run: false,
        paths: Vec::new(),
    };

    {
        let mut env = EnvGuard::new();
        env.remove("VISUAL");
        env.set("EDITOR", prepend_editor.as_os_str());
        save_with_terminal_for_test(&args, &ctx, &key_store, true).unwrap();
    }

    let template = fs::read_to_string(&template_dump).unwrap();
    assert!(template.contains("# Target branch: main\n"), "{template}");
    assert!(template.contains("# Parent: "), "{template}");
    assert!(template.contains("initial commit\n"), "{template}");
    assert!(
        template.contains("# ------------------------ >8 ------------------------\n"),
        "{template}"
    );
    assert!(template.contains("+line 2"), "{template}");
    assert!(template.contains("bin.dat"), "{template}");
    assert!(
        !template.contains('\0'),
        "binary NUL byte must not appear in editor template"
    );

    // Everything below the scissor line was stripped from the saved description.
    let (described, _, _) = saved_description_and_child(&ord);
    assert_eq!(described.description, b"Save with verbose diff");
    assert!(!ord.work().join(".ord/LAST_EDITMSG").exists());
}

#[test]
fn non_interactive_gate_blocks_editor_and_hunk_prompts_on_tty() {
    use std::io;

    use pqvcs_cli::commands::describe::{describe_with_terminal_for_test, DescribeArgs};
    use pqvcs_cli::commands::merge::{merge_with_terminal_for_test, MergeArgs};
    use pqvcs_cli::commands::save::save_with_terminal_and_input_for_test;
    use pqvcs_cli::commands::split::{split_with_terminal_and_input_for_test, SplitArgs};
    use pqvcs_cli::commands::squash::{
        squash_with_terminal_and_input_for_test, squash_with_terminal_for_test, SquashArgs,
    };
    use pqvcs_cli::CliError;

    struct PanicReader;
    impl io::Read for PanicReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            panic!("hunk selector must not read stdin when non-interactive");
        }
    }
    impl io::BufRead for PanicReader {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            panic!("hunk selector must not read stdin when non-interactive");
        }
        fn consume(&mut self, _amt: usize) {}
    }

    let helper_dir = TestDir::new("non-interactive-sentinel-editor");
    let editor_marker = helper_dir.path().join("editor-was-invoked");
    let sentinel_editor = helper_dir.path().join("sentinel-editor.sh");
    fs::write(
        &sentinel_editor,
        format!("#!/bin/sh\ntouch '{}'\nexit 99\n", editor_marker.display()),
    )
    .unwrap();
    fs::set_permissions(&sentinel_editor, fs::Permissions::from_mode(0o755)).unwrap();

    let ord = OrdHarness::shared_executable("non-interactive-commands");
    init_repo(&ord);
    write(&ord, "base.txt", b"base\n");
    ok(ord.run_in_process(["save", "-m", "base commit"]));

    let key_store = KeyStore::file(ord.key_dir());
    let base_ctx = ord.run_context();
    let agent_ctx =
        base_ctx
            .clone()
            .with_agent_credentials(pqvcs_cli::keys::AgentCredentials::from_str_pair(
                "00112233",
                "secret-key",
            ));

    let mut env = EnvGuard::new();
    env.remove("VISUAL");
    env.remove("ORD_NON_INTERACTIVE");
    env.remove("ORD_AGENT_RUN");
    env.remove("ORD_AGENT_KEY");
    env.set("EDITOR", sentinel_editor.as_os_str());

    // 1. `ord describe` without -m must return CliError::Integrate and never spawn $EDITOR.
    let describe_args = DescribeArgs {
        revision: None,
        message: Default::default(),
        force: false,
        dry_run: false,
    };
    let err = describe_with_terminal_for_test(
        &describe_args,
        &base_ctx.clone().with_non_interactive(true),
        &key_store,
        true,
    )
    .unwrap_err();
    assert!(matches!(err, CliError::Integrate(_)), "{err:?}");

    env.set("ORD_NON_INTERACTIVE", "1");
    let err =
        describe_with_terminal_for_test(&describe_args, &base_ctx, &key_store, true).unwrap_err();
    assert!(matches!(err, CliError::Integrate(_)), "{err:?}");
    env.remove("ORD_NON_INTERACTIVE");

    let err =
        describe_with_terminal_for_test(&describe_args, &agent_ctx, &key_store, true).unwrap_err();
    assert!(matches!(err, CliError::Integrate(_)), "{err:?}");
    assert!(!editor_marker.exists(), "describe spawned $EDITOR");

    // 2. `ord save` without -m skips $EDITOR under --non-interactive and ORD_NON_INTERACTIVE=1.
    let save_args = SaveArgs {
        message: Default::default(),
        include: Vec::new(),
        allow_empty: false,
        no_verify: false,
        amend: false,
        fixup: None,
        squash: None,
        no_rebase: false,
        verbose: false,
        patch: false,
        dry_run: false,
        paths: Vec::new(),
    };
    write(&ord, "a.txt", b"one\n");
    save_with_terminal_for_test(
        &save_args,
        &base_ctx.clone().with_non_interactive(true),
        &key_store,
        true,
    )
    .unwrap();
    assert!(
        !editor_marker.exists(),
        "save --non-interactive spawned $EDITOR"
    );

    write(&ord, "b.txt", b"two\n");
    env.set("ORD_NON_INTERACTIVE", "1");
    save_with_terminal_for_test(&save_args, &base_ctx, &key_store, true).unwrap();
    env.remove("ORD_NON_INTERACTIVE");
    assert!(
        !editor_marker.exists(),
        "save ORD_NON_INTERACTIVE spawned $EDITOR"
    );

    // Agent run skips $EDITOR (fails later on undelegated test agent key, never spawning editor).
    write(&ord, "c.txt", b"three\n");
    let _ = save_with_terminal_for_test(&save_args, &agent_ctx, &key_store, true);
    assert!(!editor_marker.exists(), "save in agent run spawned $EDITOR");

    let assert_patch_interactive_required = |err: CliError| {
        assert!(
            matches!(err, CliError::InteractiveRequired { .. }),
            "expected InteractiveRequired, got {err:?}"
        );
        assert_eq!(err.stable_kind(), "interactive_required");
        let rendered = err.diagnostic().render_terminal();
        assert!(!rendered.contains("VISUAL"), "{rendered}");
        assert!(!rendered.contains("EDITOR"), "{rendered}");
        assert!(!rendered.contains("-m "), "{rendered}");
    };

    // 3. `ord save -p`, `ord squash -p`, `ord split -p`, `ord restore -p`, and
    //    `ord stash push -p` fail fast without reading stdin and emit
    //    `interactive_required` with patch-specific hints.
    let save_patch_args = SaveArgs {
        patch: true,
        ..save_args
    };
    for ctx_case in [
        base_ctx.clone().with_non_interactive(true),
        agent_ctx.clone(),
    ] {
        let err = save_with_terminal_and_input_for_test(
            &save_patch_args,
            &ctx_case,
            &key_store,
            true,
            &mut PanicReader,
        )
        .unwrap_err();
        assert_patch_interactive_required(err);
    }

    let squash_patch_args = SquashArgs {
        revision: None,
        from: None,
        into: None,
        message: Default::default(),
        force: false,
        patch: true,
        hunks: Vec::new(),
        expected_tree: None,
        dry_run: false,
        paths: Vec::new(),
    };
    for ctx_case in [
        base_ctx.clone().with_non_interactive(true),
        agent_ctx.clone(),
    ] {
        let err = squash_with_terminal_and_input_for_test(
            &squash_patch_args,
            &ctx_case,
            &key_store,
            true,
            &mut PanicReader,
        )
        .unwrap_err();
        assert_patch_interactive_required(err);
    }

    let split_patch_args = SplitArgs {
        revision: None,
        message: None,
        force: false,
        patch: true,
        hunks: Vec::new(),
        expected_tree: None,
        dry_run: false,
        paths: Vec::new(),
    };
    for ctx_case in [
        base_ctx.clone().with_non_interactive(true),
        agent_ctx.clone(),
    ] {
        let err = split_with_terminal_and_input_for_test(
            &split_patch_args,
            &ctx_case,
            &key_store,
            true,
            &mut PanicReader,
        )
        .unwrap_err();
        assert_patch_interactive_required(err);
    }

    let restore_patch_args = pqvcs_cli::commands::restore::RestoreArgs {
        from: None,
        force: false,
        dry_run: false,
        patch: true,
        hunks: Vec::new(),
        expected_tree: None,
        paths: Vec::new(),
    };
    for ctx_case in [
        base_ctx.clone().with_non_interactive(true),
        agent_ctx.clone(),
    ] {
        let err = pqvcs_cli::commands::restore::restore_with_terminal_and_input_for_test(
            &restore_patch_args,
            &ctx_case,
            true,
            &mut PanicReader,
        )
        .unwrap_err();
        assert_patch_interactive_required(err);
    }
    env.set("ORD_NON_INTERACTIVE", "1");
    let err = pqvcs_cli::commands::restore::restore_with_terminal_and_input_for_test(
        &restore_patch_args,
        &base_ctx,
        true,
        &mut PanicReader,
    )
    .unwrap_err();
    assert_patch_interactive_required(err);
    env.remove("ORD_NON_INTERACTIVE");

    let stash_patch_args = pqvcs_cli_mutate::commands::stash::StashPushArgs {
        name: None,
        message: None,
        dry_run: false,
        force: false,
        patch: true,
        paths: Vec::new(),
    };
    for ctx_case in [
        base_ctx.clone().with_non_interactive(true),
        agent_ctx.clone(),
    ] {
        let err = pqvcs_cli_mutate::commands::stash::stash_push_with_terminal_and_input_for_test(
            &stash_patch_args,
            &ctx_case,
            true,
            &mut PanicReader,
        )
        .unwrap_err();
        assert_patch_interactive_required(err);
    }
    env.set("ORD_NON_INTERACTIVE", "1");
    let err = pqvcs_cli_mutate::commands::stash::stash_push_with_terminal_and_input_for_test(
        &stash_patch_args,
        &base_ctx,
        true,
        &mut PanicReader,
    )
    .unwrap_err();
    assert_patch_interactive_required(err);
    env.remove("ORD_NON_INTERACTIVE");

    // 4. `ord squash` without -m when both source and dest have descriptions skips $EDITOR.
    ok(ord.run_in_process(["save", "-m", "dest desc"]));
    write(&ord, "d.txt", b"four\n");
    ok(ord.run_in_process(["save", "-m", "source desc"]));
    let squash_args = SquashArgs {
        revision: Some("@-".to_owned()),
        from: None,
        into: None,
        message: Default::default(),
        force: false,
        patch: false,
        hunks: Vec::new(),
        expected_tree: None,
        dry_run: false,
        paths: Vec::new(),
    };
    squash_with_terminal_for_test(
        &squash_args,
        &base_ctx.clone().with_non_interactive(true),
        &key_store,
        true,
    )
    .unwrap();
    assert!(
        !editor_marker.exists(),
        "squash --non-interactive spawned $EDITOR"
    );

    // 5. `ord merge` without -m on divergent branches skips $EDITOR.
    ok(ord.run_in_process(["branch", "create", "side"]));
    write(&ord, "main_side.txt", b"main\n");
    ok(ord.run_in_process(["save", "-m", "main change"]));
    ok(ord.run_in_process(["switch", "side"]));
    write(&ord, "other_side.txt", b"side\n");
    ok(ord.run_in_process(["save", "-m", "side change"]));
    ok(ord.run_in_process(["switch", "main"]));

    let merge_args = MergeArgs {
        revisions: vec!["side".to_owned()],
        from_rehearsal: None,
        wave: None,
        strict_all_candidates: false,
        message: Default::default(),
        no_ff: false,
        force: false,
        dry_run: false,
        no_reuse_resolutions: false,
    };
    env.set("ORD_NON_INTERACTIVE", "1");
    merge_with_terminal_for_test(&merge_args, &base_ctx, &key_store, true).unwrap();
    env.remove("ORD_NON_INTERACTIVE");
    assert!(
        !editor_marker.exists(),
        "merge ORD_NON_INTERACTIVE spawned $EDITOR"
    );
}

#[test]
fn non_interactive_rebase_engines_refuse_editor_including_reword_and_squash() {
    let ord = OrdHarness::shared("rebase-non-interactive-guards");
    init_repo(&ord);

    write(&ord, "base.txt", b"base\n");
    ok(ord.run_in_process(["save", "-m", "base"]));
    ok(ord.run_in_process(["branch", "create", "base-ref"]));

    write(&ord, "a.txt", b"a\n");
    ok(ord.run_in_process(["save", "-m", "commit A"]));
    write(&ord, "b.txt", b"b\n");
    ok(ord.run_in_process(["save", "-m", "commit B"]));

    let helper_dir = TestDir::new("rebase-ni-editor-helpers");
    let editor_marker = helper_dir.path().join("editor-invoked");
    let trap_editor = helper_dir.path().join("trap-editor.sh");
    fs::write(
        &trap_editor,
        format!(
            "#!/bin/sh\necho invoked > '{}'\nexit 0\n",
            editor_marker.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&trap_editor, fs::Permissions::from_mode(0o755)).unwrap();

    // 1. Atomic engine (`ord rebase -i <base>`) refuses under --non-interactive,
    //    ORD_NON_INTERACTIVE=1, and active agent run even when $EDITOR is set.
    {
        let mut env = EnvGuard::new();
        env.remove("VISUAL");
        env.set("EDITOR", trap_editor.as_os_str());
        env.remove("ORD_NON_INTERACTIVE");
        env.remove("ORD_AGENT_RUN");
        env.remove("ORD_AGENT_KEY");

        let out = ord.run_in_process(["--non-interactive", "--json", "rebase", "-i", "base-ref"]);
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("\"kind\":\"interactive_required\""),
            "{stderr}"
        );
        assert!(
            !editor_marker.exists(),
            "atomic rebase --non-interactive launched $EDITOR"
        );

        env.set("ORD_NON_INTERACTIVE", "1");
        let out = ord.run_in_process(["--json", "rebase", "-i", "base-ref"]);
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("\"kind\":\"interactive_required\""),
            "{stderr}"
        );
        assert!(
            !editor_marker.exists(),
            "atomic rebase ORD_NON_INTERACTIVE launched $EDITOR"
        );
        env.remove("ORD_NON_INTERACTIVE");

        let out = ord.run_in_process_with_env(
            &ord.work(),
            ["--json", "rebase", "-i", "base-ref"],
            &[("ORD_AGENT_RUN", Some(std::ffi::OsStr::new("00112233")))],
        );
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("\"kind\":\"interactive_required\""),
            "{stderr}"
        );
        assert!(
            !editor_marker.exists(),
            "atomic rebase in agent run launched $EDITOR"
        );
    }

    // 2. Stateful engine (`ord rebase -i -d <base>`) refuses under --non-interactive,
    //    ORD_NON_INTERACTIVE=1, and active agent run even when $EDITOR is set.
    {
        let mut env = EnvGuard::new();
        env.remove("VISUAL");
        env.set("EDITOR", trap_editor.as_os_str());
        env.remove("ORD_NON_INTERACTIVE");
        env.remove("ORD_AGENT_RUN");
        env.remove("ORD_AGENT_KEY");

        let out = ord.run_in_process([
            "--non-interactive",
            "--json",
            "rebase",
            "-i",
            "-d",
            "base-ref",
        ]);
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("\"kind\":\"interactive_required\""),
            "{stderr}"
        );
        assert!(
            !editor_marker.exists(),
            "stateful rebase --non-interactive launched $EDITOR"
        );

        env.set("ORD_NON_INTERACTIVE", "1");
        let out = ord.run_in_process(["--json", "rebase", "-i", "-d", "base-ref"]);
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("\"kind\":\"interactive_required\""),
            "{stderr}"
        );
        assert!(
            !editor_marker.exists(),
            "stateful rebase ORD_NON_INTERACTIVE launched $EDITOR"
        );
        env.remove("ORD_NON_INTERACTIVE");

        let out = ord.run_in_process_with_env(
            &ord.work(),
            ["--json", "rebase", "-i", "-d", "base-ref"],
            &[("ORD_AGENT_RUN", Some(std::ffi::OsStr::new("00112233")))],
        );
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("\"kind\":\"interactive_required\""),
            "{stderr}"
        );
        assert!(
            !editor_marker.exists(),
            "stateful rebase in agent run launched $EDITOR"
        );
    }

    // 3. Stateful engine `reword` and `squash` steps via `--continue` refuse
    //    to launch `$EDITOR` when `--non-interactive` is active.
    for (label, second_action) in [("reword", "reword"), ("squash", "squash")] {
        let plan_editor = helper_dir.path().join(format!("plan-{label}.sh"));
        fs::write(
            &plan_editor,
            format!(
                "#!/bin/sh\nawk 'BEGIN{{n=0}} /^pick /{{n++; if(n==1) sub(/^pick /,\"edit \"); else if(n==2) sub(/^pick /,\"{second_action} \")}} {{print}}' \"$1\" > \"$1.tmp\" && mv \"$1.tmp\" \"$1\"\n"
            ),
        )
        .unwrap();
        fs::set_permissions(&plan_editor, fs::Permissions::from_mode(0o755)).unwrap();

        // Start scripted interactive rebase (non-interactive inactive) so it pauses on `edit`.
        {
            let mut env = EnvGuard::new();
            env.remove("VISUAL");
            env.set("EDITOR", plan_editor.as_os_str());
            env.remove("ORD_NON_INTERACTIVE");
            env.remove("ORD_AGENT_RUN");
            env.remove("ORD_AGENT_KEY");
            let started = ord.run_in_process(["rebase", "-i", "-d", "base-ref"]);
            assert!(
                started.status.success(),
                "{label}: expected pause on edit, stderr: {}",
                String::from_utf8_lossy(&started.stderr)
            );
        }

        // Resuming with `--non-interactive` and `$EDITOR` set must fail fast on reword/squash.
        {
            let mut env = EnvGuard::new();
            env.remove("VISUAL");
            env.set("EDITOR", trap_editor.as_os_str());
            env.remove("ORD_NON_INTERACTIVE");
            env.remove("ORD_AGENT_RUN");
            env.remove("ORD_AGENT_KEY");

            let out = ord.run_in_process(["--non-interactive", "--json", "rebase", "--continue"]);
            assert!(
                !out.status.success(),
                "{label}: --continue should fail fast"
            );
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.contains("\"kind\":\"interactive_required\""),
                "{label}: {stderr}"
            );
            assert!(
                !editor_marker.exists(),
                "{label}: rebase --continue --non-interactive launched $EDITOR"
            );
        }

        ok(ord.run_in_process(["rebase", "--abort"]));
    }
}
