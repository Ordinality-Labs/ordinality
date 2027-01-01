//! Regression tests for non-interactive, `ORD_NON_INTERACTIVE=1`, and
//! `--json` interactive guards on `ord agent review` and `ord tag set`.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, BufRead};

use pqvcs_cli::commands::RunContext;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::test_env::EnvGuard;
use pqvcs_cli::wc::scan;
use pqvcs_cli_agent::commands::agent::{
    agent_review_with_terminal_and_input_for_test, AgentReviewArgs,
};
use pqvcs_cli_test_support::{
    agent_signer as build_agent_signer, current_view, init_repo, ok_output as ok, stderr, stdout,
    with_write_repo, write_work as write, OrdHarness,
};
use pqvcs_kernel::record::op_type;

fn op_count(ord: &OrdHarness) -> usize {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    idx.ops().len()
}

#[test]
fn agent_review_pty_non_interactive_env_and_json_fail_fast_with_dry_run_hint() {
    struct PanicReader;

    impl io::Read for PanicReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            panic!("agent review must not read stdin when non-interactive or --json");
        }
    }

    impl BufRead for PanicReader {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            panic!("agent review must not read stdin when non-interactive or --json");
        }

        fn consume(&mut self, _amt: usize) {}
    }

    let ord = OrdHarness::shared("agent-review-pty-non-interactive");
    init_repo(&ord);

    write(&ord, "a.txt", b"a1\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    let finished_run = [0xe9; 16];
    with_write_repo(&ord, |repo, idx, device| {
        let a1 = build_agent_signer(repo, device, finished_run, b"local:coder", true);
        let v = current_view(repo, idx);
        record(repo, idx, &a1, op_type::RUN_START, &v, &[], None).unwrap();
        write(&ord, "a.txt", b"a2\n");
        let scan::RevisionScan { changed, state, .. } =
            scan::scan_revision(repo, idx, &[]).unwrap();
        if let Some((view, rev)) = changed {
            record(repo, idx, &a1, op_type::SNAPSHOT, &view, &[rev], None).unwrap();
        }
        state.save(repo).unwrap();
        let v = current_view(repo, idx);
        record(repo, idx, &a1, op_type::RUN_END, &v, &[], None).unwrap();
    });

    let ops_before = op_count(&ord);
    let args = AgentReviewArgs {
        run: "e9e9".to_owned(),
        exclude: Vec::new(),
        save: false,
        message: None,
        dry_run: false,
        paths: Vec::new(),
    };

    let mut env = EnvGuard::new();
    env.set("ORD_KEY_DIR", ord.key_dir());
    env.set("ORD_ALLOW_UNENCRYPTED_KEY", "1");
    env.remove("ORD_NON_INTERACTIVE");
    let base_ctx = RunContext::resolve_from(&ord.work(), &[], None).unwrap();

    // 1. Simulated PTY (`is_terminal = true`) with `--non-interactive`.
    let err = agent_review_with_terminal_and_input_for_test(
        &args,
        &base_ctx.clone().with_non_interactive(true),
        true,
        &mut PanicReader,
    )
    .expect_err("PTY with --non-interactive must fail fast");
    assert_eq!(err.stable_kind(), "interactive_required");
    assert!(
        err.diagnostic()
            .hint
            .as_deref()
            .is_some_and(|h| h.contains("--dry-run")),
        "expected --dry-run hint, got: {:?}",
        err.diagnostic().hint
    );

    // 2. Simulated PTY (`is_terminal = true`) with `ORD_NON_INTERACTIVE=1`.
    env.set("ORD_NON_INTERACTIVE", "1");
    let err =
        agent_review_with_terminal_and_input_for_test(&args, &base_ctx, true, &mut PanicReader)
            .expect_err("PTY with ORD_NON_INTERACTIVE=1 must fail fast");
    env.remove("ORD_NON_INTERACTIVE");
    assert_eq!(err.stable_kind(), "interactive_required");
    assert!(
        err.diagnostic()
            .hint
            .as_deref()
            .is_some_and(|h| h.contains("--dry-run")),
        "expected --dry-run hint, got: {:?}",
        err.diagnostic().hint
    );

    // 3. Simulated PTY (`is_terminal = true`) with `--json` without `--dry-run`.
    let err = agent_review_with_terminal_and_input_for_test(
        &args,
        &base_ctx.clone().with_json(true),
        true,
        &mut PanicReader,
    )
    .expect_err("PTY with --json must fail fast without --dry-run");
    assert_eq!(err.stable_kind(), "interactive_required");
    assert!(
        err.diagnostic()
            .hint
            .as_deref()
            .is_some_and(|h| h.contains("--dry-run")),
        "expected --dry-run hint, got: {:?}",
        err.diagnostic().hint
    );

    assert_eq!(op_count(&ord), ops_before);
}

#[test]
fn tag_set_annotated_and_signed_without_message_fail_fast_under_non_interactive_and_json() {
    let ord = OrdHarness::shared("tag-set-non-interactive-guards");
    ok(ord.run_in_process(["init", "--no-git"]));

    fs::write(ord.work().join("hello.txt"), b"v1\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "initial"]));

    let marker = ord.work().parent().unwrap().join("tag-editor-invoked");
    let _ = fs::remove_file(&marker);
    #[cfg(unix)]
    let sentinel_editor = {
        use std::os::unix::fs::PermissionsExt;
        let script = ord.work().parent().unwrap().join("tag-sentinel.sh");
        fs::write(
            &script,
            format!("#!/bin/sh\ntouch '{}'\nexit 99\n", marker.display()),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        script.into_os_string()
    };
    #[cfg(not(unix))]
    let sentinel_editor = std::ffi::OsString::from("ord-sentinel-editor-must-not-run");

    for flag in ["-a", "-s"] {
        // 1. `--non-interactive` refuses without spawning $EDITOR.
        let out = ord.run_in_process_with_env(
            &ord.work(),
            ["--non-interactive", "tag", "set", flag, "v1.0.0"],
            &[
                ("VISUAL", None),
                ("EDITOR", Some(sentinel_editor.as_os_str())),
                ("ORD_NON_INTERACTIVE", None),
            ],
        );
        assert_ne!(out.status.code(), Some(0), "flag={flag}");
        let err_text = stderr(&out);
        assert!(
            err_text.contains("-m") && err_text.contains("-F"),
            "expected -m/-F guidance for tag set {flag} --non-interactive, got: {err_text}"
        );
        assert!(
            !marker.exists(),
            "tag set {flag} --non-interactive spawned $EDITOR"
        );

        // 2. `ORD_NON_INTERACTIVE=1` refuses without spawning $EDITOR.
        let out = ord.run_in_process_with_env(
            &ord.work(),
            ["tag", "set", flag, "v1.0.0"],
            &[
                ("VISUAL", None),
                ("EDITOR", Some(sentinel_editor.as_os_str())),
                ("ORD_NON_INTERACTIVE", Some(OsStr::new("1"))),
            ],
        );
        assert_ne!(out.status.code(), Some(0), "flag={flag}");
        let err_text = stderr(&out);
        assert!(
            err_text.contains("-m") && err_text.contains("-F"),
            "expected -m/-F guidance for tag set {flag} ORD_NON_INTERACTIVE=1, got: {err_text}"
        );
        assert!(
            !marker.exists(),
            "tag set {flag} ORD_NON_INTERACTIVE=1 spawned $EDITOR"
        );

        // 3. `--json` returns a structured JSON error without spawning $EDITOR.
        let out = ord.run_in_process_with_env(
            &ord.work(),
            ["tag", "set", flag, "v1.0.0", "--json"],
            &[
                ("VISUAL", None),
                ("EDITOR", Some(sentinel_editor.as_os_str())),
                ("ORD_NON_INTERACTIVE", None),
            ],
        );
        assert_ne!(out.status.code(), Some(0), "flag={flag}");
        let json_text = stderr(&out);
        assert!(
            out.stdout.is_empty()
                && json_text.contains("\"ok\":false")
                && json_text.contains("interactive_required")
                && json_text.contains("-m")
                && json_text.contains("-F"),
            "expected structured interactive_required JSON error with -m/-F on stderr for tag set {flag}, got stdout={} stderr={json_text}",
            stdout(&out)
        );
        assert!(!marker.exists(), "tag set {flag} --json spawned $EDITOR");
    }

    // No tags should have been created.
    let tags = stdout(&ok(ord.run_in_process(["tag", "list"])));
    assert!(!tags.contains("v1.0.0"), "unexpected tag created: {tags}");
}
