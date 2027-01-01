//! End-to-end CLI integration tests for the shared message composer (`-F`/`--file`,
//! `commit.template`, `--trailer`, `-s`/`--signoff`, and `.ord/LAST_EDITMSG` recovery).

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;
use std::io::Cursor;
use std::path::PathBuf;

use pqvcs_cli::commands::save::{save_with_terminal_and_input_for_test, SaveArgs};
#[cfg(unix)]
use pqvcs_cli::test_env::EnvGuard;
use pqvcs_keystore::KeyStore;

use super::cli_save::saved_description_and_child;
use pqvcs_cli_test_support::{
    init_repo_with_snapshot as init_repo, ok_output as ok, stderr, stdout, write_work as write,
    OrdHarness, TestDir,
};

#[test]
fn save_file_stdin_json_trailers_signoff_and_conflicts() {
    let ord = OrdHarness::shared_executable("msg-composer-save");
    init_repo(&ord);

    let msg_dir = TestDir::new("msg-composer-files");
    let msg_path = msg_dir.path().join("msg.txt");
    fs::write(&msg_path, "Multi-line subject\n\nDetailed body line.\n").unwrap();

    // 1. `ord save -F <PATH> --trailer ... --json` succeeds without `-m`.
    write(&ord, "a.txt", b"alpha\n");
    let out = ok(ord.run_in_process([
        "save",
        "-F",
        msg_path.to_str().unwrap(),
        "--trailer",
        "Reviewed-by: Alice <alice@example.com>",
        "--trailer",
        "Co-authored-by=Bob <bob@example.com>",
        "--json",
    ]));
    assert!(stdout(&out).contains("\"ok\":true"), "{}", stdout(&out));
    let (described, _, _) = saved_description_and_child(&ord);
    assert_eq!(
        String::from_utf8_lossy(&described.description),
        "Multi-line subject\n\nDetailed body line.\n\n\
         Reviewed-by: Alice <alice@example.com>\n\
         Co-authored-by: Bob <bob@example.com>"
    );

    // 2. Reject `-m` combined with `-F`.
    let bad_combo = ord.run_in_process(["save", "-m", "inline", "-F", msg_path.to_str().unwrap()]);
    assert!(!bad_combo.status.success());

    // 3. Reject missing `-F` file with a clear error.
    let missing_file = ord.run_in_process(["save", "-F", "does-not-exist-message.txt"]);
    assert!(!missing_file.status.success());
    assert!(
        stderr(&missing_file).contains("failed to read message file"),
        "{}",
        stderr(&missing_file)
    );

    // 4. Reject `-s`/`--signoff` when user.name / user.email are not configured.
    write(&ord, "b.txt", b"beta\n");
    let no_id = ord.run_in_process(["save", "-m", "needs identity", "-s"]);
    assert!(!no_id.status.success());
    assert!(
        stderr(&no_id).contains("user.name and user.email"),
        "{}",
        stderr(&no_id)
    );

    // 5. Configure identity and save from stdin (`-F -`) with `-s` and deduplication.
    ok(ord.run_in_process(["config", "set", "--local", "user.name", "Ada Lovelace"]));
    ok(ord.run_in_process(["config", "set", "--local", "user.email", "ada@example.com"]));

    let ctx = ord.run_context();
    let key_store = KeyStore::file(ord.key_dir());
    let mut stdin =
        Cursor::new(b"From stdin\n\nSigned-off-by: Ada Lovelace <ada@example.com>\n".to_vec());
    let mut stdin_args = SaveArgs {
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
    stdin_args.message.file = Some(PathBuf::from("-"));
    stdin_args.message.signoff = true;
    save_with_terminal_and_input_for_test(&stdin_args, &ctx, &key_store, false, &mut stdin)
        .unwrap();

    let (described, _, _) = saved_description_and_child(&ord);
    assert_eq!(
        String::from_utf8_lossy(&described.description),
        "From stdin\n\nSigned-off-by: Ada Lovelace <ada@example.com>"
    );

    // 6. Reject `-F -` combined with `-p`/`--patch`.
    stdin_args.patch = true;
    let mut empty = Cursor::new(Vec::<u8>::new());
    let err =
        save_with_terminal_and_input_for_test(&stdin_args, &ctx, &key_store, true, &mut empty)
            .unwrap_err();
    assert!(err.to_string().contains("stdin"), "{err}");
}

#[test]
fn describe_squash_and_merge_accept_file_trailers_and_signoff() {
    let ord = OrdHarness::shared_executable("msg-composer-mutate");
    init_repo(&ord);
    ok(ord.run_in_process(["config", "set", "--local", "user.name", "Grace Hopper"]));
    ok(ord.run_in_process([
        "config",
        "set",
        "--local",
        "user.email",
        "grace@example.com",
    ]));

    write(&ord, "base.txt", b"base\n");
    ok(ord.run_in_process(["save", "-m", "base commit"]));

    let msg_dir = TestDir::new("msg-composer-mutate-files");
    let desc_file = msg_dir.path().join("describe.txt");
    fs::write(&desc_file, "Rewritten via file\n").unwrap();

    // 1. Non-interactive `ord describe -F <PATH> --trailer ... -s` succeeds without `-m`.
    ok(ord.run_in_process([
        "describe",
        "-r",
        "@-",
        "-F",
        desc_file.to_str().unwrap(),
        "--trailer",
        "Ticket=ENG-99",
        "-s",
    ]));
    let log_desc = stdout(&ok(ord.run_in_process(["log", "-r", "@-", "--no-graph"])));
    assert!(log_desc.contains("Rewritten via file"), "{log_desc}");
    assert!(log_desc.contains("Ticket: ENG-99"), "{log_desc}");
    assert!(
        log_desc.contains("Signed-off-by: Grace Hopper <grace@example.com>"),
        "{log_desc}"
    );

    // 2. `ord squash -F <PATH> --trailer ...` works.
    write(&ord, "extra.txt", b"extra\n");
    ok(ord.run_in_process(["save", "-m", "second commit"]));
    let squash_file = msg_dir.path().join("squash.txt");
    fs::write(&squash_file, "Squashed summary\n").unwrap();
    ok(ord.run_in_process([
        "squash",
        "-r",
        "@-",
        "-F",
        squash_file.to_str().unwrap(),
        "--trailer",
        "Reviewed-by: Carol",
    ]));
    let log_squash = stdout(&ok(ord.run_in_process(["log", "-r", "@-", "--no-graph"])));
    assert!(log_squash.contains("Squashed summary"), "{log_squash}");
    assert!(log_squash.contains("Reviewed-by: Carol"), "{log_squash}");

    // 3. `ord merge --no-ff -F <PATH> --trailer ... -s` works.
    ok(ord.run_in_process(["branch", "create", "side"]));
    ok(ord.run_in_process(["switch", "side"]));
    write(&ord, "side.txt", b"side\n");
    ok(ord.run_in_process(["save", "-m", "side work"]));
    ok(ord.run_in_process(["switch", "main"]));
    write(&ord, "main.txt", b"main\n");
    ok(ord.run_in_process(["save", "-m", "main work"]));

    let merge_file = msg_dir.path().join("merge.txt");
    fs::write(&merge_file, "Merge side into main\n").unwrap();
    ok(ord.run_in_process([
        "merge",
        "side",
        "--no-ff",
        "-F",
        merge_file.to_str().unwrap(),
        "--trailer",
        "Approved-by: Eve",
        "-s",
    ]));
    let log_merge = stdout(&ok(ord.run_in_process(["log", "-r", "@-", "--no-graph"])));
    assert!(log_merge.contains("Merge side into main"), "{log_merge}");
    assert!(log_merge.contains("Approved-by: Eve"), "{log_merge}");
    assert!(
        log_merge.contains("Signed-off-by: Grace Hopper <grace@example.com>"),
        "{log_merge}"
    );
}

#[cfg(unix)]
#[test]
fn commit_template_precedence_and_last_editmsg_recovery_with_dash_f() {
    use std::os::unix::fs::PermissionsExt;

    let ord = OrdHarness::shared_executable("msg-composer-template");
    init_repo(&ord);
    write(&ord, "work.txt", b"hello\n");

    let helper_dir = TestDir::new("msg-composer-template-helpers");
    let global_tmpl = helper_dir.path().join("global.tmpl");
    let local_tmpl = helper_dir.path().join("local.tmpl");
    fs::write(&global_tmpl, "Global template header\n\nRefs: #GLOBAL\n").unwrap();
    fs::write(&local_tmpl, "Local template header\n\nRefs: #LOCAL\n").unwrap();

    let captured = helper_dir.path().join("captured.txt");
    let capture_editor = helper_dir.path().join("capture-editor.sh");
    fs::write(
        &capture_editor,
        format!("#!/bin/sh\nset -e\ncp \"$1\" '{}'\n", captured.display()),
    )
    .unwrap();
    fs::set_permissions(&capture_editor, fs::Permissions::from_mode(0o755)).unwrap();

    // Global `commit.template` populates the interactive buffer.
    ok(ord.run_in_process([
        "config",
        "set",
        "--global",
        "commit.template",
        global_tmpl.to_str().unwrap(),
    ]));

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

    // Failing pre-save hook lets us inspect the template AND recover `.ord/LAST_EDITMSG` with `-F`.
    ok(ord.run_in_process(["config", "set", "pre_save_hook", "exit 1"]));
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
        buf.starts_with("Global template header\n\nRefs: #GLOBAL\n\n# Please enter"),
        "{buf}"
    );

    // Local `commit.template` overrides global `commit.template`.
    ok(ord.run_in_process([
        "config",
        "set",
        "--local",
        "commit.template",
        local_tmpl.to_str().unwrap(),
    ]));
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
        buf.starts_with("Local template header\n\nRefs: #LOCAL\n\n# Please enter"),
        "{buf}"
    );

    // Recover `.ord/LAST_EDITMSG` using `ord save -F .ord/LAST_EDITMSG`.
    ok(ord.run_in_process(["config", "set", "pre_save_hook", "exit 0"]));
    let draft = ord.work().join(".ord/LAST_EDITMSG");
    assert!(draft.exists());
    ok(ord.run_in_process(["save", "-F", ".ord/LAST_EDITMSG"]));
    let (described, _, _) = saved_description_and_child(&ord);
    assert_eq!(
        String::from_utf8_lossy(&described.description),
        "Local template header\n\nRefs: #LOCAL"
    );
}
