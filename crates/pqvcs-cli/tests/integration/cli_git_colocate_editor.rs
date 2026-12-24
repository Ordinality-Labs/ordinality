//! Integration test verifying colocated Git `core.editor` resolution during
//! interactive `ord save`.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use pqvcs_cli::commands::save::{save_with_terminal_for_test, SaveArgs};
use pqvcs_cli::commands::RunContext;
use pqvcs_cli::test_env::EnvGuard;
use pqvcs_keystore::KeyStore;

use crate::cli_git_colocate::{git_ok, ok, ord_command};
use crate::common::OrdHarness;

#[test]
fn save_tty_uses_colocated_git_core_editor_read_only_without_writing_config_cache() {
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
        amend: false,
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
