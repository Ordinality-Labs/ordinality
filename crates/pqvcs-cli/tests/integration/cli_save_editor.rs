//! CLI integration tests for interactive `ord save` draft persistence and
//! enriched editor templates.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use pqvcs_cli::commands::save::{save_with_terminal_for_test, SaveArgs};
use pqvcs_cli::commands::RunContext;
use pqvcs_cli::test_env::EnvGuard;
use pqvcs_keystore::KeyStore;

use super::cli_save::saved_description_and_child;
use pqvcs_cli_test_support::{
    init_repo_with_snapshot as init_repo, ok_output as ok, write_work as write, OrdHarness, TestDir,
};

#[test]
fn save_tty_persists_last_editmsg_on_hook_failure_and_cleans_up_on_success() {
    let ord = OrdHarness::new("save-tty-draft-persist");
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
    ok(ord.run(["config", "set", "pre_save_hook", "exit 1"]));

    let ctx = RunContext::resolve_from(&ord.work(), &[], None).unwrap();
    let key_store = KeyStore::file(ord.key_dir());
    let args = SaveArgs {
        message: None,
        include: Vec::new(),
        allow_empty: false,
        no_verify: false,
        amend: false,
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
    ok(ord.run(["config", "set", "pre_save_hook", "exit 0"]));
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
    let ord = OrdHarness::new("save-tty-verbose");
    init_repo(&ord);
    write(&ord, "note.txt", b"line 1\n");
    ok(ord.run(["save", "-m", "initial commit"]));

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

    let ctx = RunContext::resolve_from(&ord.work(), &[], None).unwrap();
    let key_store = KeyStore::file(ord.key_dir());
    let args = SaveArgs {
        message: None,
        include: Vec::new(),
        allow_empty: false,
        no_verify: false,
        amend: false,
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

    let ord = OrdHarness::new("non-interactive-commands");
    init_repo(&ord);
    write(&ord, "base.txt", b"base\n");
    ok(ord.run(["save", "-m", "base commit"]));

    let key_store = KeyStore::file(ord.key_dir());
    let base_ctx = RunContext::resolve_from(&ord.work(), &[], None).unwrap();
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
        message: None,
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
        message: None,
        include: Vec::new(),
        allow_empty: false,
        no_verify: false,
        amend: false,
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

    // 3. `ord save -p`, `ord squash -p`, and `ord split -p` fail fast without reading stdin.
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
        assert!(matches!(err, CliError::Editor(_)), "{err:?}");
    }

    let squash_patch_args = SquashArgs {
        revision: None,
        from: None,
        into: None,
        message: None,
        force: false,
        patch: true,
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
        assert!(matches!(err, CliError::Editor(_)), "{err:?}");
    }

    let split_patch_args = SplitArgs {
        revision: None,
        message: None,
        force: false,
        patch: true,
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
        assert!(matches!(err, CliError::Editor(_)), "{err:?}");
    }

    // 4. `ord squash` without -m when both source and dest have descriptions skips $EDITOR.
    ok(ord.run(["save", "-m", "dest desc"]));
    write(&ord, "d.txt", b"four\n");
    ok(ord.run(["save", "-m", "source desc"]));
    let squash_args = SquashArgs {
        revision: Some("@-".to_owned()),
        from: None,
        into: None,
        message: None,
        force: false,
        patch: false,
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
    ok(ord.run(["branch", "create", "side"]));
    write(&ord, "main_side.txt", b"main\n");
    ok(ord.run(["save", "-m", "main change"]));
    ok(ord.run(["switch", "side"]));
    write(&ord, "other_side.txt", b"side\n");
    ok(ord.run(["save", "-m", "side change"]));
    ok(ord.run(["switch", "main"]));

    let merge_args = MergeArgs {
        revisions: vec!["side".to_owned()],
        message: None,
        no_ff: false,
        force: false,
        dry_run: false,
    };
    env.set("ORD_NON_INTERACTIVE", "1");
    merge_with_terminal_for_test(&merge_args, &base_ctx, &key_store, true).unwrap();
    env.remove("ORD_NON_INTERACTIVE");
    assert!(
        !editor_marker.exists(),
        "merge ORD_NON_INTERACTIVE spawned $EDITOR"
    );

    // 6. `ord stash push -p` and `ord restore -p` must fail fast on a simulated
    // TTY without reading stdin under --non-interactive, ORD_NON_INTERACTIVE=1,
    // and active agent runs.
    let stash_args = pqvcs_cli_mutate::commands::stash::StashPushArgs {
        name: Some("non-interactive-stash".to_owned()),
        message: Some("should fail".to_owned()),
        patch: true,
        force: false,
        dry_run: false,
        paths: Vec::new(),
    };
    let restore_args = pqvcs_cli::commands::restore::RestoreArgs {
        from: None,
        patch: true,
        force: false,
        dry_run: false,
        paths: Vec::new(),
    };
    for (label, ctx, env_val) in [
        (
            "--non-interactive",
            base_ctx.clone().with_non_interactive(true),
            None,
        ),
        ("ORD_NON_INTERACTIVE=1", base_ctx.clone(), Some("1")),
        ("active agent run", agent_ctx.clone(), None),
    ] {
        if let Some(v) = env_val {
            env.set("ORD_NON_INTERACTIVE", v);
        }
        let err = pqvcs_cli_mutate::commands::stash::stash_push_with_terminal_and_input_for_test(
            &stash_args,
            &ctx,
            true,
            &mut PanicReader,
        )
        .unwrap_err();
        assert!(
            matches!(err, CliError::Editor(_)),
            "stash push -p under {label}: {err:?}"
        );

        let err = pqvcs_cli::commands::restore::restore_with_terminal_and_input_for_test(
            &restore_args,
            &ctx,
            true,
            &mut PanicReader,
        )
        .unwrap_err();
        assert!(
            matches!(err, CliError::Editor(_)),
            "restore -p under {label}: {err:?}"
        );
        env.remove("ORD_NON_INTERACTIVE");
    }
}
