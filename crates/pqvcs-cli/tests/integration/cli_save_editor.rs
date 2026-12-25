//! CLI integration tests for interactive `ord save` draft persistence and
//! enriched editor templates.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use pqvcs_cli::commands::save::{save_with_terminal_for_test, SaveArgs};
use pqvcs_cli::commands::RunContext;
use pqvcs_cli::test_env::EnvGuard;
use pqvcs_keystore::KeyStore;

use super::cli_save::saved_description_and_child;
use pqvcs_cli_test_support::common::{
    init_repo_with_snapshot as init_repo, ok_output as ok, write_work as write, OrdHarness,
};

#[test]
fn save_tty_persists_last_editmsg_on_hook_failure_and_cleans_up_on_success() {
    let ord = OrdHarness::new("save-tty-draft-persist");
    init_repo(&ord);
    write(&ord, "work.txt", b"hello\n");

    let helper_dir = pqvcs_cli_test_support::common::TestDir::new("save-draft-helpers");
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
        json: false,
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

    let helper_dir = pqvcs_cli_test_support::common::TestDir::new("save-verbose-helpers");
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
        json: false,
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
