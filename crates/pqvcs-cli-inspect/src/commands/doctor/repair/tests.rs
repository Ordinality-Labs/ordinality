use std::io::{self, BufRead, Cursor, Read};

use pqvcs_cli_core::env::EnvGuard;
use pqvcs_cli_core::keys::{AgentCredentials, AGENT_KEY_VAR, AGENT_RUN_VAR};
use pqvcs_cli_runtime::run_context::NON_INTERACTIVE_VAR;
use pqvcs_cli_runtime::term::Presentation;

use super::*;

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

#[test]
fn confirm_fix_returns_needs_yes_when_non_interactive_even_on_tty() {
    let mut env = EnvGuard::new();
    env.remove(NON_INTERACTIVE_VAR);
    env.remove(AGENT_RUN_VAR);
    env.remove(AGENT_KEY_VAR);

    let planned = vec![PlannedRepair::MissingRepoLock {
        workspace_dir: PathBuf::from("."),
        lock_path: PathBuf::from(".ord/lock"),
    }];
    let base_ctx = RunContext::without_directory(Presentation::plain()).without_agent_credentials();
    let non_interactive_ctx = base_ctx.clone().with_non_interactive(true);
    let agent_ctx = base_ctx
        .clone()
        .with_agent_credentials(AgentCredentials::from_str_pair("00112233", "secret-key"));
    let json_ctx = base_ctx.clone().with_json(true);

    for (ctx, tty) in [
        (&base_ctx, false),
        (&non_interactive_ctx, true),
        (&agent_ctx, true),
        (&json_ctx, true),
    ] {
        let err = confirm_fix(ctx, false, tty, &planned, &mut PanicReader).unwrap_err();
        assert!(matches!(err, CliError::NeedsYes), "{err:?}");
        assert_eq!(err.stable_kind(), "confirmation_required");
    }

    env.set(NON_INTERACTIVE_VAR, "1");
    let err = confirm_fix(&base_ctx, false, true, &planned, &mut PanicReader).unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");
    env.remove(NON_INTERACTIVE_VAR);

    // --yes bypasses confirmation without touching stdin.
    assert!(confirm_fix(
        &non_interactive_ctx,
        true,
        false,
        &planned,
        &mut PanicReader
    )
    .unwrap());
}

#[test]
fn confirm_fix_blocks_prompt_under_tty_when_non_interactive() {
    let mut env = EnvGuard::new();
    env.remove(NON_INTERACTIVE_VAR);
    env.remove(AGENT_RUN_VAR);
    env.remove(AGENT_KEY_VAR);

    let base = RunContext::without_directory(Presentation::plain());
    let planned = [PlannedRepair::MissingRepoLock {
        workspace_dir: PathBuf::from("/tmp/ws"),
        lock_path: PathBuf::from("/tmp/ws/.ord/lock"),
    }];
    let mut out = Vec::new();

    let err = confirm_fix_in(
        &base.clone().with_non_interactive(true),
        false,
        true,
        &planned,
        &mut PanicReader,
        &mut out,
    )
    .unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");

    env.set(NON_INTERACTIVE_VAR, "1");
    let err = confirm_fix_in(&base, false, true, &planned, &mut PanicReader, &mut out).unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");
    env.remove(NON_INTERACTIVE_VAR);

    let agent = base
        .clone()
        .with_agent_credentials(AgentCredentials::from_str_pair("00112233", "secret-key"));
    let err =
        confirm_fix_in(&agent, false, true, &planned, &mut PanicReader, &mut out).unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");

    assert!(confirm_fix_in(
        &base.clone().with_non_interactive(true),
        true,
        true,
        &planned,
        &mut PanicReader,
        &mut out,
    )
    .unwrap());

    let mut yes_in = Cursor::new(b"y\n".to_vec());
    assert!(confirm_fix_in(&base, false, true, &planned, &mut yes_in, &mut out).unwrap());
}
