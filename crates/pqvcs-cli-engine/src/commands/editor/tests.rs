use super::*;
use crate::env::EnvGuard;

#[test]
fn parse_edited_message_strips_comments_and_trims_whitespace() {
    let raw =
        "\n  Add interactive prompts  \n\n# Comment line\nDetails here.\n# Another comment\n\n";
    assert_eq!(
        parse_edited_message(raw).unwrap(),
        "Add interactive prompts  \n\nDetails here."
    );
}

#[test]
fn parse_edited_message_rejects_empty_or_comment_only_input() {
    assert!(matches!(
        parse_edited_message(""),
        Err(CliError::Editor(msg)) if msg.contains("empty description")
    ));
    assert!(matches!(
        parse_edited_message("   \n# comment\n\t\n# another\n"),
        Err(CliError::Editor(msg)) if msg.contains("empty description")
    ));
}

#[test]
fn resolve_editor_prefers_layered_precedence_and_errors_when_unset() {
    let resolve = |visual, editor, local, global, git, fallback: Option<&str>| {
        resolve_editor_from_layers(visual, editor, local, global, git, || {
            fallback.map(PathBuf::from)
        })
    };

    // $VISUAL beats everything.
    let spec = resolve(
        Some("code --wait"),
        Some("vi"),
        Some("local-ed"),
        Some("global-ed"),
        Some("git-ed"),
        Some("/usr/bin/nano"),
    )
    .unwrap();
    assert_eq!(spec.program, OsString::from("code"));
    assert_eq!(spec.args, vec![OsString::from("--wait")]);

    // Blank $VISUAL falls through to $EDITOR.
    let spec = resolve(
        Some("   "),
        Some("nano -w"),
        Some("local-ed"),
        Some("global-ed"),
        Some("git-ed"),
        Some("/usr/bin/vi"),
    )
    .unwrap();
    assert_eq!(spec.program, OsString::from("nano"));
    assert_eq!(spec.args, vec![OsString::from("-w")]);

    // Local core.editor beats global core.editor, git core.editor, and OS fallback.
    let spec = resolve(
        None,
        None,
        Some("\"local editor\" --flag 'a b'"),
        Some("global-ed"),
        Some("git-ed"),
        Some("/usr/bin/nano"),
    )
    .unwrap();
    assert_eq!(spec.program, OsString::from("local editor"));
    assert_eq!(
        spec.args,
        vec![OsString::from("--flag"), OsString::from("a b")]
    );

    // Global core.editor beats git core.editor and OS fallback.
    let spec = resolve(
        None,
        None,
        None,
        Some("hx --grammar"),
        Some("git-ed"),
        Some("/usr/bin/nano"),
    )
    .unwrap();
    assert_eq!(spec.program, OsString::from("hx"));
    assert_eq!(spec.args, vec![OsString::from("--grammar")]);

    // Colocated git core.editor beats OS fallback.
    let spec = resolve(
        None,
        None,
        None,
        None,
        Some("vim -f"),
        Some("/usr/bin/nano"),
    )
    .unwrap();
    assert_eq!(spec.program, OsString::from("vim"));
    assert_eq!(spec.args, vec![OsString::from("-f")]);

    // OS fallback is used when no explicit editor is configured.
    let spec = resolve(None, None, None, None, None, Some("/usr/bin/nano")).unwrap();
    assert_eq!(spec.program, OsString::from("/usr/bin/nano"));
    assert!(spec.args.is_empty());

    // Actionable error when nothing is configured and no OS fallback exists.
    let err = resolve(None, None, None, None, None, None).unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("ord config set --global core.editor"), "{msg}");
    assert!(msg.contains("$VISUAL"), "{msg}");
    assert!(msg.contains("$EDITOR"), "{msg}");
    assert!(msg.contains("-m <MESSAGE>"), "{msg}");

    let err = resolve(Some("   "), Some(""), None, None, None, None).unwrap_err();
    assert!(err.to_string().contains("$VISUAL"), "{err}");

    let err = resolve(Some("vim 'unterminated"), None, None, None, None, None).unwrap_err();
    assert!(
        err.to_string().contains("unterminated quote in $VISUAL"),
        "{err}"
    );

    let err = resolve(None, None, Some("vim 'unterminated"), None, None, None).unwrap_err();
    assert!(
        err.to_string()
            .contains("unterminated quote in core.editor"),
        "{err}"
    );
}

#[test]
fn resolve_editor_command_reads_thread_local_env_overrides() {
    let tmp = TempEditorDir::create().unwrap();
    let mut guard = EnvGuard::new();
    guard.set("ORD_CONFIG_HOME", tmp.path().as_os_str());
    guard.set("PATH", "");
    guard.remove("VISUAL");
    guard.set("EDITOR", "ed -s");
    let spec = resolve_editor_command().unwrap();
    assert_eq!(spec.program, OsString::from("ed"));
    assert_eq!(spec.args, vec![OsString::from("-s")]);

    guard.set("VISUAL", "hx");
    let spec = resolve_editor_command().unwrap();
    assert_eq!(spec.program, OsString::from("hx"));
    assert!(spec.args.is_empty());

    guard.remove("VISUAL");
    guard.remove("EDITOR");
    assert!(resolve_editor_command().is_err());
}

#[cfg(unix)]
#[test]
fn find_fallback_editor_prefers_nano_then_vi_on_unix_path() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempEditorDir::create().unwrap();
    let bin_vi = tmp.path().join("bin-vi");
    let bin_nano = tmp.path().join("bin-nano");
    fs::create_dir_all(&bin_vi).unwrap();
    fs::create_dir_all(&bin_nano).unwrap();

    let vi = bin_vi.join("vi");
    fs::write(&vi, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&vi, fs::Permissions::from_mode(0o755)).unwrap();

    let mut guard = EnvGuard::new();
    guard.set("PATH", bin_vi.as_os_str());
    assert_eq!(find_fallback_editor(), Some(vi.clone()));

    let nano = bin_nano.join("nano");
    fs::write(&nano, "#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&nano, fs::Permissions::from_mode(0o755)).unwrap();

    let joined = std::env::join_paths([&bin_vi, &bin_nano]).unwrap();
    guard.set("PATH", &joined);
    assert_eq!(find_fallback_editor(), Some(nano));

    guard.set("PATH", "");
    assert_eq!(find_fallback_editor(), None);
}

#[test]
fn parse_edited_message_truncates_at_scissor_line() {
    let raw = format!(
        "Add verbose diff support\n\n# Comment above scissor\nBody details.\n\
         {SCISSOR_LINE}\n\
         # Everything below is ignored.\n\
         diff --git a/foo.txt b/foo.txt\n\
         --- a/foo.txt\n\
         +++ b/foo.txt\n\
         +new line\n"
    );
    assert_eq!(
        parse_edited_message(&raw).unwrap(),
        "Add verbose diff support\n\nBody details."
    );

    let empty_above_scissor =
        format!("  \n# only comments above\n{SCISSOR_LINE}\n+diff line that must be ignored\n");
    assert!(matches!(
        parse_edited_message(&empty_above_scissor),
        Err(CliError::Editor(msg)) if msg.contains("empty description")
    ));
}

#[test]
fn write_and_remove_draft_message_overwrites_privately_and_ignores_missing() {
    let tmp = TempEditorDir::create().unwrap();
    let path = write_draft_message(tmp.path(), "first draft").unwrap();
    assert_eq!(path, tmp.path().join(LAST_EDITMSG_FILE));
    assert_eq!(fs::read_to_string(&path).unwrap(), "first draft");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // Overwriting an existing draft succeeds and preserves private permissions.
    let path2 = write_draft_message(tmp.path(), "second draft").unwrap();
    assert_eq!(path2, path);
    assert_eq!(fs::read_to_string(&path).unwrap(), "second draft");

    remove_draft_message(&path).unwrap();
    assert!(!path.exists());
    // Removing an already-absent draft is a no-op.
    remove_draft_message(&path).unwrap();
}

#[test]
fn temp_editor_dir_removes_itself_on_drop() {
    let dir_path;
    let file_path;
    {
        let tmp = TempEditorDir::create().unwrap();
        dir_path = tmp.path().to_path_buf();
        file_path = dir_path.join("ORD_EDITMSG");
        write_private_file(&file_path, b"# hello\n").unwrap();
        assert!(dir_path.is_dir());
        assert!(file_path.is_file());
    }
    assert!(!dir_path.exists());
    assert!(!file_path.exists());
}

#[test]
fn resolve_editor_for_repo_interactive_gates_before_resolving_editor() {
    use pqvcs_cli_core::keys::AgentCredentials;
    use pqvcs_cli_runtime::run_context::NON_INTERACTIVE_VAR;
    use pqvcs_cli_runtime::term::Presentation;
    use pqvcs_kernel::crypto::keys::Profile;
    use pqvcs_kernel::hash::HashAlgorithm;

    let tmp = TempEditorDir::create().unwrap();
    let repo = Repo::init(tmp.path(), HashAlgorithm::Sha384, Profile::Default).unwrap();

    let mut guard = EnvGuard::new();
    guard.remove(NON_INTERACTIVE_VAR);
    guard.remove("ORD_AGENT_RUN");
    guard.remove("ORD_AGENT_KEY");
    guard.remove("VISUAL");
    guard.set("EDITOR", "ed -s");

    let ctx = RunContext::without_directory(Presentation::plain());
    let spec = resolve_editor_for_repo_interactive(&repo, &ctx, true, "ord test").unwrap();
    assert_eq!(spec.program, OsString::from("ed"));

    // Non-TTY fails fast even when $EDITOR is configured.
    let err = resolve_editor_for_repo_interactive(&repo, &ctx, false, "ord test").unwrap_err();
    assert!(matches!(err, CliError::Editor(_)), "{err:?}");

    // --non-interactive fails fast even on a TTY with $EDITOR set.
    let non_interactive = ctx.clone().with_non_interactive(true);
    let err =
        resolve_editor_for_repo_interactive(&repo, &non_interactive, true, "ord test").unwrap_err();
    assert!(matches!(err, CliError::Editor(_)), "{err:?}");

    // ORD_NON_INTERACTIVE=1 fails fast even on a TTY with $EDITOR set.
    guard.set(NON_INTERACTIVE_VAR, "1");
    let err = resolve_editor_for_repo_interactive(&repo, &ctx, true, "ord test").unwrap_err();
    assert!(matches!(err, CliError::Editor(_)), "{err:?}");
    guard.remove(NON_INTERACTIVE_VAR);

    // Active agent run fails fast even on a TTY with $EDITOR set.
    let agent_ctx = ctx
        .clone()
        .with_agent_credentials(AgentCredentials::from_str_pair("00112233", "secret-key"));
    let err = resolve_editor_for_repo_interactive(&repo, &agent_ctx, true, "ord test").unwrap_err();
    assert!(matches!(err, CliError::Editor(_)), "{err:?}");
}
