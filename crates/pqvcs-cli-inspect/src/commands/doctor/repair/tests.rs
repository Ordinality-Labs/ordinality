use super::{confirm_fix_in, CliError, PathBuf, PlannedRepair, RunContext};
use crate::env::EnvGuard;
use crate::keys::{AgentCredentials, AGENT_KEY_VAR, AGENT_RUN_VAR};
use crate::term::Presentation;
use pqvcs_cli_runtime::run_context::NON_INTERACTIVE_VAR;
use std::io::{self, Cursor};

struct PanicReader;
impl io::Read for PanicReader {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        panic!("doctor --fix must not read stdin when non-interactive");
    }
}
impl io::BufRead for PanicReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        panic!("doctor --fix must not read stdin when non-interactive");
    }
    fn consume(&mut self, _amt: usize) {}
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
