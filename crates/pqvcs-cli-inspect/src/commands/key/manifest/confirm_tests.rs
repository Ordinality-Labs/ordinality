use pqvcs_cli_runtime::run_context::{RunContext, NON_INTERACTIVE_VAR};
use pqvcs_cli_runtime::term::Presentation;

use super::confirm_key_import_with_terminal;
use crate::env::EnvGuard;
use crate::error::CliError;
use crate::keys::{AgentCredentials, AGENT_KEY_VAR, AGENT_RUN_VAR};

#[test]
fn confirm_key_import_fails_fast_with_needs_yes_under_non_interactive_env_and_agent_run() {
    let mut env = EnvGuard::new();
    env.remove(NON_INTERACTIVE_VAR);
    env.remove(AGENT_RUN_VAR);
    env.remove(AGENT_KEY_VAR);

    let ctx = RunContext::without_directory(Presentation::plain());

    // --yes bypasses confirmation even when non-interactive.
    assert!(confirm_key_import_with_terminal(
        &ctx.clone().with_non_interactive(true),
        true,
        true,
        1,
        "local"
    )
    .unwrap());

    // --non-interactive fails fast on a TTY with NeedsYes (confirmation_required).
    let err = confirm_key_import_with_terminal(
        &ctx.clone().with_non_interactive(true),
        false,
        true,
        1,
        "local",
    )
    .unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");
    assert_eq!(err.stable_kind(), "confirmation_required");

    // ORD_NON_INTERACTIVE=1 fails fast on a TTY with NeedsYes.
    env.set(NON_INTERACTIVE_VAR, "1");
    let err = confirm_key_import_with_terminal(&ctx, false, true, 1, "local").unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");
    env.remove(NON_INTERACTIVE_VAR);

    // Active agent run fails fast on a TTY with NeedsYes.
    let agent_ctx = ctx
        .clone()
        .with_agent_credentials(AgentCredentials::from_str_pair("00112233", "secret-key"));
    let err = confirm_key_import_with_terminal(&agent_ctx, false, true, 1, "local").unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");
}
