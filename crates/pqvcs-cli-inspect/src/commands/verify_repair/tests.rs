use std::io;
use std::path::PathBuf;

use super::super::local_metadata::{LocalMetadataFailure, LocalMetadataReport};
use super::local_metadata::local_metadata_repair_prompt;
use super::{run_repair_confirmation, CliError, RunContext};

struct PanicReader;

impl io::Read for PanicReader {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        panic!("verify --repair must not read stdin when non-interactive");
    }
}

impl io::BufRead for PanicReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        panic!("verify --repair must not read stdin when non-interactive");
    }

    fn consume(&mut self, _amt: usize) {}
}

#[test]
fn repair_confirmation_blocks_prompt_when_non_interactive_env_or_agent_run() {
    let mut env = crate::env::EnvGuard::new();
    env.remove(pqvcs_cli_runtime::run_context::NON_INTERACTIVE_VAR);
    env.remove(pqvcs_cli_core::keys::AGENT_RUN_VAR);
    env.remove(pqvcs_cli_core::keys::AGENT_KEY_VAR);

    let base_ctx = RunContext::without_directory(crate::term::Presentation::plain());
    let mut out = Vec::new();

    // 1. --non-interactive returns NeedsYes without reading stdin even on a TTY.
    let err = run_repair_confirmation(
        &base_ctx.clone().with_non_interactive(true),
        false,
        true,
        "Proceed? [y/N] ",
        &mut PanicReader,
        &mut out,
    )
    .unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");
    assert!(out.is_empty());

    // 2. ORD_NON_INTERACTIVE=1 returns NeedsYes without reading stdin.
    env.set(pqvcs_cli_runtime::run_context::NON_INTERACTIVE_VAR, "1");
    let err = run_repair_confirmation(
        &base_ctx,
        false,
        true,
        "Proceed? [y/N] ",
        &mut PanicReader,
        &mut out,
    )
    .unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");

    // 3. Empty ORD_NON_INTERACTIVE="" is treated as unset and prompts on a TTY.
    env.set(pqvcs_cli_runtime::run_context::NON_INTERACTIVE_VAR, "");
    let mut yes_input = io::Cursor::new(b"y\n".to_vec());
    assert!(run_repair_confirmation(
        &base_ctx,
        false,
        true,
        "Proceed? [y/N] ",
        &mut yes_input,
        &mut out,
    )
    .unwrap());
    env.remove(pqvcs_cli_runtime::run_context::NON_INTERACTIVE_VAR);

    // 4. Active agent run returns NeedsYes without reading stdin.
    let agent_ctx = base_ctx.clone().with_agent_credentials(
        pqvcs_cli_core::keys::AgentCredentials::from_str_pair("00112233", "secret-key"),
    );
    let err = run_repair_confirmation(
        &agent_ctx,
        false,
        true,
        "Proceed? [y/N] ",
        &mut PanicReader,
        &mut out,
    )
    .unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");

    // 5. --yes bypasses confirmation even when non-interactive.
    assert!(run_repair_confirmation(
        &base_ctx.with_non_interactive(true),
        true,
        true,
        "Proceed? [y/N] ",
        &mut PanicReader,
        &mut out,
    )
    .unwrap());
}

#[test]
fn local_metadata_repair_prompt_warns_for_corrupt_rebase_state() {
    let report = LocalMetadataReport {
        rebase_state_corrupt: Some(LocalMetadataFailure {
            path: PathBuf::from(".ord/rebase-state"),
            reason: "corrupt rebase-state: missing schema header".to_owned(),
            display: "corrupt local metadata .ord/rebase-state: corrupt rebase-state: missing schema header".to_owned(),
        }),
        ..LocalMetadataReport::default()
    };
    let prompt = local_metadata_repair_prompt(&report);
    assert!(prompt.contains(".ord/rebase-state"), "{prompt}");
    assert!(
        prompt.contains("cannot restore the pre-rebase view automatically"),
        "{prompt}"
    );
    assert!(prompt.contains("ord status"), "{prompt}");
}
