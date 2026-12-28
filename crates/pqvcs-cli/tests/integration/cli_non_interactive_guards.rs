//! Integration tests verifying that `RunContext::is_interactive` is enforced
//! across all five previously bypassing CLI workflows:
//! - `ord doctor --fix`
//! - `ord key import`
//! - atomic `ord rebase -i <BASE>`
//! - stepwise `ord rebase -i -d <DEST>` (todo, `reword`, and `squash`)
//! - `ord restore -p/--patch`
//! - `ord stash push -p/--patch`

use std::fs;
use std::io::{self, BufRead, Read};

#[cfg(unix)]
use pqvcs_cli::commands::rebase::{rebase_with_terminal_for_test, RebaseArgs};
use pqvcs_cli::commands::restore::{restore_with_terminal_and_input_for_test, RestoreArgs};
use pqvcs_cli::commands::RunContext;
use pqvcs_cli::error::CliError;
use pqvcs_cli::keys::AgentCredentials;
#[cfg(unix)]
use pqvcs_cli::ops::OpIndex;
#[cfg(unix)]
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::test_env::EnvGuard;
use pqvcs_cli_mutate::commands::stash::{
    stash_push_with_terminal_and_input_for_test, StashPushArgs,
};
use pqvcs_cli_runtime::run_context::NON_INTERACTIVE_VAR;
use pqvcs_cli_test_support::{
    init_repo_with_snapshot as init_repo, ok_output as ok, text, write_work as write, OrdHarness,
    TestDir,
};

struct PanicReader;

impl Read for PanicReader {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        panic!("non-interactive run must not read from stdin");
    }
}

impl BufRead for PanicReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        panic!("non-interactive run must not read from stdin");
    }

    fn consume(&mut self, _amt: usize) {
        panic!("non-interactive run must not read from stdin");
    }
}

#[cfg(unix)]
fn op_count(ord: &OrdHarness) -> usize {
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let (idx, _) = OpIndex::open(&repo).unwrap();
    idx.ops().len()
}

fn agent_ctx_for(base: &RunContext) -> RunContext {
    base.clone()
        .with_agent_credentials(AgentCredentials::from_str_pair("00112233", "secret-key"))
}

#[test]
fn doctor_fix_without_yes_returns_needs_yes_when_non_interactive() {
    let ord = OrdHarness::new("non-interactive-doctor-fix");
    init_repo(&ord);
    write(&ord, "a.txt", b"hello\n");
    ok(ord.run(["save", "-m", "init"]));

    // Create a safe, deterministic repairable item: missing `.ord/lock`.
    let lock_path = ord.work().join(".ord/lock");
    if lock_path.exists() {
        fs::remove_file(&lock_path).unwrap();
    }
    assert!(!lock_path.exists());

    // --non-interactive --json returns confirmation_required without repairing.
    let out = ord.run_in_process(["--non-interactive", "--json", "doctor", "--fix"]);
    assert!(!out.status.success());
    let combined = format!("{}{}", text(&out.stdout), text(&out.stderr));
    assert!(
        combined.contains("\"kind\":\"confirmation_required\""),
        "expected confirmation_required JSON kind, got: {combined}"
    );
    assert!(!lock_path.exists());

    // ORD_NON_INTERACTIVE=1 returns confirmation_required without repairing.
    let mut env = EnvGuard::new();
    env.set(NON_INTERACTIVE_VAR, "1");
    let out = ord.run_in_process(["--json", "doctor", "--fix"]);
    env.remove(NON_INTERACTIVE_VAR);
    assert!(!out.status.success());
    let combined = format!("{}{}", text(&out.stdout), text(&out.stderr));
    assert!(
        combined.contains("\"kind\":\"confirmation_required\""),
        "expected confirmation_required JSON kind, got: {combined}"
    );
    assert!(!lock_path.exists());
}

#[test]
fn key_import_without_yes_returns_needs_yes_when_non_interactive() {
    let ord = OrdHarness::new("non-interactive-key-import");
    init_repo(&ord);
    write(&ord, "a.txt", b"hello\n");
    ok(ord.run(["save", "-m", "init"]));

    let manifest_dir = TestDir::new("non-interactive-key-manifest");
    let manifest_path = manifest_dir.path().join("team.manifest");
    ok(ord.run([
        "key",
        "export-manifest",
        "--label",
        "ci-signer",
        "-o",
        manifest_path.to_str().unwrap(),
    ]));

    let local_trust = ord.work().join(".ord/trust");
    assert!(!local_trust.exists());

    let manifest_str = manifest_path.to_str().unwrap();
    let out = ord.run_in_process([
        "--non-interactive",
        "key",
        "import",
        "--local",
        manifest_str,
    ]);
    assert!(!out.status.success());
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("refusing to apply without confirmation") && stderr.contains("--yes"),
        "expected NeedsYes diagnostic, got: {stderr}"
    );
    assert!(!local_trust.exists());

    let mut env = EnvGuard::new();
    env.set(NON_INTERACTIVE_VAR, "1");
    let out = ord.run_in_process(["key", "import", "--local", manifest_str]);
    env.remove(NON_INTERACTIVE_VAR);
    assert!(!out.status.success());
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("refusing to apply without confirmation") && stderr.contains("--yes"),
        "expected NeedsYes diagnostic, got: {stderr}"
    );
    assert!(!local_trust.exists());
}

#[test]
fn restore_patch_and_stash_push_patch_fail_fast_when_non_interactive_even_on_tty() {
    let ord = OrdHarness::new("non-interactive-patch-modes");
    init_repo(&ord);
    write(&ord, "file.txt", b"line 1\nline 2\n");
    ok(ord.run(["save", "-m", "base"]));
    write(&ord, "file.txt", b"line 1\nline 2 modified\n");

    let mut env = EnvGuard::new();
    env.remove(NON_INTERACTIVE_VAR);
    env.remove("ORD_AGENT_RUN");
    env.remove("ORD_AGENT_KEY");
    env.set("ORD_KEY_DIR", ord.key_dir().as_os_str());

    let base_ctx = RunContext::resolve_from(&ord.work(), &[], None)
        .unwrap()
        .without_agent_credentials();
    let non_interactive_ctx = base_ctx.clone().with_non_interactive(true);
    let agent_ctx = agent_ctx_for(&base_ctx);

    let restore_args = RestoreArgs {
        from: None,
        force: false,
        dry_run: false,
        patch: true,
        paths: Vec::new(),
    };
    let stash_args = StashPushArgs {
        message: None,
        name: None,
        force: false,
        dry_run: false,
        patch: true,
        paths: Vec::new(),
    };

    for ctx_case in [&non_interactive_ctx, &agent_ctx] {
        let err = restore_with_terminal_and_input_for_test(
            &restore_args,
            ctx_case,
            true,
            &mut PanicReader,
        )
        .unwrap_err();
        assert!(
            matches!(err, CliError::InteractiveRequired { .. }),
            "{err:?}"
        );

        let err = stash_push_with_terminal_and_input_for_test(
            &stash_args,
            ctx_case,
            true,
            &mut PanicReader,
        )
        .unwrap_err();
        assert!(
            matches!(err, CliError::InteractiveRequired { .. }),
            "{err:?}"
        );
    }

    env.set(NON_INTERACTIVE_VAR, "1");
    let err =
        restore_with_terminal_and_input_for_test(&restore_args, &base_ctx, true, &mut PanicReader)
            .unwrap_err();
    assert!(
        matches!(err, CliError::InteractiveRequired { .. }),
        "{err:?}"
    );

    let err =
        stash_push_with_terminal_and_input_for_test(&stash_args, &base_ctx, true, &mut PanicReader)
            .unwrap_err();
    assert!(
        matches!(err, CliError::InteractiveRequired { .. }),
        "{err:?}"
    );
    env.remove(NON_INTERACTIVE_VAR);
}

#[cfg(unix)]
#[test]
fn rebase_interactive_atomic_and_stepwise_fail_fast_without_spawning_editor_or_mutating() {
    use std::os::unix::fs::PermissionsExt;

    let ord = OrdHarness::new("non-interactive-rebase-i");
    init_repo(&ord);

    write(&ord, "base.txt", b"base\n");
    ok(ord.run(["save", "-m", "base"]));
    write(&ord, "a.txt", b"a\n");
    ok(ord.run(["save", "-m", "commit A"]));
    write(&ord, "b.txt", b"b\n");
    ok(ord.run(["save", "-m", "commit B"]));
    write(&ord, "c.txt", b"c\n");
    ok(ord.run(["save", "-m", "commit C"]));
    // Leave an unsaved working-copy edit to verify refused stepwise start does NOT snapshot.
    write(&ord, "dirty.txt", b"unsaved\n");

    let helper_dir = TestDir::new("non-interactive-rebase-editors");
    let sentinel_marker = helper_dir.path().join("editor-was-spawned");
    let sentinel_editor = helper_dir.path().join("sentinel-editor.sh");
    fs::write(
        &sentinel_editor,
        format!(
            "#!/bin/sh\necho spawned > '{}'\nexit 0\n",
            sentinel_marker.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&sentinel_editor, fs::Permissions::from_mode(0o755)).unwrap();

    let mut env = EnvGuard::new();
    env.remove(NON_INTERACTIVE_VAR);
    env.remove("ORD_AGENT_RUN");
    env.remove("ORD_AGENT_KEY");
    env.remove("VISUAL");
    env.set("ORD_KEY_DIR", ord.key_dir().as_os_str());
    env.set("EDITOR", sentinel_editor.as_os_str());

    let base_ctx = RunContext::resolve_from(&ord.work(), &[], None)
        .unwrap()
        .without_agent_credentials();
    let non_interactive_ctx = base_ctx.clone().with_non_interactive(true);
    let agent_ctx = agent_ctx_for(&base_ctx);

    let atomic_args = RebaseArgs {
        revision: None,
        source: None,
        branch: None,
        destination: Vec::new(),
        insert_after: None,
        insert_before: None,
        interactive: true,
        base: Some("@---".to_owned()),
        exec: Vec::new(),
        continue_rebase: false,
        abort: false,
        force: false,
        dry_run: false,
        no_reuse_resolutions: false,
    };
    let stepwise_args = RebaseArgs {
        revision: None,
        source: Some("@--".to_owned()),
        branch: None,
        destination: vec!["@---".to_owned()],
        insert_after: None,
        insert_before: None,
        interactive: true,
        base: None,
        exec: Vec::new(),
        continue_rebase: false,
        abort: false,
        force: false,
        dry_run: false,
        no_reuse_resolutions: false,
    };

    let ops_before = op_count(&ord);

    // 1. Atomic and stepwise start fail fast under --non-interactive, ORD_NON_INTERACTIVE=1,
    //    and active agent runs even on a TTY with $EDITOR set, and leave the repo untouched.
    for args in [&atomic_args, &stepwise_args] {
        for ctx_case in [&non_interactive_ctx, &agent_ctx] {
            let err = rebase_with_terminal_for_test(args, ctx_case, true).unwrap_err();
            assert!(
                matches!(err, CliError::InteractiveRequired { .. }),
                "{err:?}"
            );
        }
        env.set(NON_INTERACTIVE_VAR, "1");
        let err = rebase_with_terminal_for_test(args, &base_ctx, true).unwrap_err();
        assert!(
            matches!(err, CliError::InteractiveRequired { .. }),
            "{err:?}"
        );
        env.remove(NON_INTERACTIVE_VAR);

        // Non-TTY without an explicitly configured editor also fails fast.
        env.remove("EDITOR");
        let err = rebase_with_terminal_for_test(args, &base_ctx, false).unwrap_err();
        assert!(
            matches!(err, CliError::InteractiveRequired { .. }),
            "{err:?}"
        );
        env.set("EDITOR", sentinel_editor.as_os_str());
    }
    assert!(
        !sentinel_marker.exists(),
        "editor must never be spawned when non-interactive"
    );
    assert_eq!(
        op_count(&ord),
        ops_before,
        "refused interactive rebase must not snapshot or mutate oplog"
    );
    assert!(!ord.work().join(".ord/rebase-state").exists());

    // 2. Stepwise `reword` and `squash` steps during `--continue` must also fail fast
    //    when non-interactive without spawning $EDITOR.
    fs::remove_file(ord.work().join("dirty.txt")).unwrap();
    for (step_name, todo_body) in [
        (
            "reword",
            r#"#!/bin/sh
set -eu
FILE="$1"
LA=$(grep "commit A$" "$FILE" | head -n 1)
LB=$(grep "commit B$" "$FILE" | head -n 1)
LC=$(grep "commit C$" "$FILE" | head -n 1)
{
    echo "$LA" | sed 's/^pick /edit /'
    echo "$LB" | sed 's/^pick /reword /'
    echo "$LC"
} > "$FILE"
"#,
        ),
        (
            "squash",
            r#"#!/bin/sh
set -eu
FILE="$1"
LA=$(grep "commit A$" "$FILE" | head -n 1)
LB=$(grep "commit B$" "$FILE" | head -n 1)
LC=$(grep "commit C$" "$FILE" | head -n 1)
{
    echo "$LA" | sed 's/^pick /edit /'
    echo "$LB" | sed 's/^pick /squash /'
    echo "$LC"
} > "$FILE"
"#,
        ),
    ] {
        let pause_editor = helper_dir.path().join(format!("pause-{step_name}.sh"));
        fs::write(&pause_editor, todo_body).unwrap();
        fs::set_permissions(&pause_editor, fs::Permissions::from_mode(0o755)).unwrap();

        // Start interactively on a TTY so we pause at `edit commit A` with `reword`/`squash` queued next.
        env.set("EDITOR", pause_editor.as_os_str());
        let start_args = RebaseArgs {
            revision: None,
            source: Some("@---".to_owned()),
            branch: None,
            destination: vec!["@----".to_owned()],
            insert_after: None,
            insert_before: None,
            interactive: true,
            base: None,
            exec: Vec::new(),
            continue_rebase: false,
            abort: false,
            force: false,
            dry_run: false,
            no_reuse_resolutions: false,
        };
        rebase_with_terminal_for_test(&start_args, &base_ctx, true)
            .expect("interactive pause at edit step should succeed");
        assert!(ord.work().join(".ord/rebase-state").is_file());

        // Now switch $EDITOR to sentinel and attempt `--continue` in non-interactive modes.
        env.set("EDITOR", sentinel_editor.as_os_str());
        let continue_args = RebaseArgs {
            revision: None,
            source: None,
            branch: None,
            destination: Vec::new(),
            insert_after: None,
            insert_before: None,
            interactive: false,
            base: None,
            exec: Vec::new(),
            continue_rebase: true,
            abort: false,
            force: false,
            dry_run: false,
            no_reuse_resolutions: false,
        };

        let err =
            rebase_with_terminal_for_test(&continue_args, &non_interactive_ctx, true).unwrap_err();
        assert!(
            matches!(err, CliError::InteractiveRequired { .. }),
            "{step_name} --non-interactive: {err:?}"
        );

        env.set(NON_INTERACTIVE_VAR, "1");
        let err = rebase_with_terminal_for_test(&continue_args, &base_ctx, true).unwrap_err();
        assert!(
            matches!(err, CliError::InteractiveRequired { .. }),
            "{step_name} ORD_NON_INTERACTIVE: {err:?}"
        );
        env.remove(NON_INTERACTIVE_VAR);

        let err = rebase_with_terminal_for_test(&continue_args, &agent_ctx, true).unwrap_err();
        assert!(
            matches!(err, CliError::InteractiveRequired { .. }),
            "{step_name} agent run: {err:?}"
        );

        assert!(
            !sentinel_marker.exists(),
            "{step_name} step spawned $EDITOR while non-interactive"
        );

        ok(ord.run(["rebase", "--abort"]));
    }
}
