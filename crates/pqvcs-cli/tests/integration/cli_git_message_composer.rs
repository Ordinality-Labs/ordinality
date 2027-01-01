//! Colocated Git integration tests for shared message composer features:
//! - Read-only `commit.template` fallback from colocated Git config (never creating `config-cache`).
//! - Read-only `user.name`/`user.email` fallback for `-s`/`--signoff`.
//! - Git export with `git_provenance_trailers = true` appending `Ord-Signer:` in the same trailer
//!   paragraph without duplicating authored trailers.

use std::fs;
#[cfg(unix)]
use std::io::Cursor;

use crate::in_process_runner::ok_ord_in_process;
#[cfg(unix)]
use pqvcs_cli::commands::save::{save_with_terminal_and_input_for_test, SaveArgs};
#[cfg(unix)]
use pqvcs_cli::test_env::EnvGuard;
use pqvcs_cli_test_support::git::{colocated_repo, git_ok};
#[cfg(unix)]
use pqvcs_keystore::KeyStore;

#[cfg(unix)]
#[test]
fn colocated_git_commit_template_fallback_is_read_only() {
    use std::os::unix::fs::PermissionsExt;

    let ord = colocated_repo("git-commit-template-fallback");
    let template_path = ord.dir().join("git-commit-template.txt");
    fs::write(&template_path, "Git template subject\n\nTicket: GIT-42\n").unwrap();
    git_ok(
        &ord,
        &["config", "commit.template", template_path.to_str().unwrap()],
    );

    // Ensure no config-cache exists before interactive save runs.
    let cache_path = ord.work().join(".ord/git/config-cache");
    if cache_path.exists() {
        fs::remove_file(&cache_path).unwrap();
    }
    assert!(!cache_path.exists());

    fs::write(ord.work().join("hello.txt"), "hello\n").unwrap();

    // Capture editor buffer and exit cleanly; pre_save_hook aborts so we inspect template cleanly.
    let captured = ord.dir().join("captured-template.txt");
    let capture_editor = ord.dir().join("capture-editor.sh");
    fs::write(
        &capture_editor,
        format!("#!/bin/sh\ncp \"$1\" \"{}\"\n", captured.display()),
    )
    .unwrap();
    fs::set_permissions(&capture_editor, fs::Permissions::from_mode(0o755)).unwrap();

    ok_ord_in_process(&ord, &["config", "set", "pre_save_hook", "exit 1"]);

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

    {
        let mut env = EnvGuard::new();
        env.set("ORD_CONFIG_HOME", ord.dir().join("config-home"));
        env.remove("VISUAL");
        env.set("EDITOR", capture_editor.as_os_str());
        let mut empty = Cursor::new(Vec::<u8>::new());
        let err = save_with_terminal_and_input_for_test(&args, &ctx, &key_store, true, &mut empty)
            .unwrap_err();
        assert!(err.to_string().contains("hook"), "{err}");
    }

    let buf = fs::read_to_string(&captured).unwrap();
    assert!(
        buf.starts_with("Git template subject\n\nTicket: GIT-42\n\n# Please enter"),
        "{buf}"
    );
    assert!(
        !cache_path.exists(),
        "read-only commit.template fallback must not create .ord/git/config-cache"
    );
}

#[test]
fn colocated_git_signoff_fallback_and_export_provenance_trailers() {
    let ord = colocated_repo("git-signoff-fallback-export");
    git_ok(&ord, &["config", "user.name", "Colocated Author"]);
    git_ok(&ord, &["config", "user.email", "colocated@example.com"]);

    // Enable provenance trailers on export; do not set ord user.name / user.email.
    ok_ord_in_process(&ord, &["config", "set", "git_provenance_trailers", "true"]);

    let cache_path = ord.work().join(".ord/git/config-cache");
    if cache_path.exists() {
        fs::remove_file(&cache_path).unwrap();
    }

    fs::write(ord.work().join("feature.txt"), "feature content\n").unwrap();
    ok_ord_in_process(
        &ord,
        &[
            "save",
            "-m",
            "Colocated feature",
            "--trailer",
            "Reviewed-by: Bob <bob@example.com>",
            "-s",
        ],
    );

    // Check saved description in Ord repository via `ord show @-`.
    let show_out = ok_ord_in_process(&ord, &["show", "@-"]);
    let show_stdout = String::from_utf8_lossy(&show_out.stdout);
    assert!(
        show_stdout.contains("Colocated feature"),
        "expected subject in ord show @-:\n{show_stdout}"
    );
    assert!(
        show_stdout.contains("Reviewed-by: Bob <bob@example.com>"),
        "expected Reviewed-by trailer in ord show @-:\n{show_stdout}"
    );
    assert!(
        show_stdout.contains("Signed-off-by: Colocated Author <colocated@example.com>"),
        "expected Signed-off-by trailer in ord show @-:\n{show_stdout}"
    );

    // Colocated `ord save` exports to Git automatically; verify trailers are in one paragraph
    // with no duplicates.
    let raw_msg = git_ok(&ord, &["log", "-1", "--format=%B"]);
    let msg = String::from_utf8(raw_msg).unwrap();
    assert!(
        msg.starts_with(
            "Colocated feature\n\nReviewed-by: Bob <bob@example.com>\nSigned-off-by: Colocated Author <colocated@example.com>\nOrd-Signer: "
        ),
        "expected single trailer paragraph with Ord-Signer appended, got:\n{msg}"
    );
    assert_eq!(
        msg.matches("Reviewed-by: Bob <bob@example.com>").count(),
        1,
        "Reviewed-by trailer must not be duplicated:\n{msg}"
    );
    assert_eq!(
        msg.matches("Signed-off-by: Colocated Author <colocated@example.com>")
            .count(),
        1,
        "Signed-off-by trailer must not be duplicated:\n{msg}"
    );
    assert_eq!(
        msg.matches("Ord-Signer: ").count(),
        1,
        "Ord-Signer trailer must appear once:\n{msg}"
    );
}
