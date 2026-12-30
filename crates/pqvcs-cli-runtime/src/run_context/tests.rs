use super::{
    AgentCredentials, Presentation, RunContext, AGENT_KEY_VAR, AGENT_RUN_VAR, NON_INTERACTIVE_VAR,
};
use crate::env::EnvGuard;

#[test]
fn is_interactive_gates_on_tty_flag_env_and_agent_run() {
    let mut env = EnvGuard::new();
    env.remove(NON_INTERACTIVE_VAR);
    env.remove(AGENT_RUN_VAR);
    env.remove(AGENT_KEY_VAR);

    let ctx = RunContext::without_directory(Presentation::plain());
    assert!(!ctx.non_interactive());
    assert!(!ctx.is_interactive(false));
    assert!(ctx.is_interactive(true));

    // Explicit --non-interactive disables interactivity even on a TTY.
    let non_interactive_ctx = ctx.clone().with_non_interactive(true);
    assert!(non_interactive_ctx.non_interactive());
    assert!(!non_interactive_ctx.is_interactive(true));
    assert!(!non_interactive_ctx.is_interactive(false));

    // Non-empty ORD_NON_INTERACTIVE disables interactivity on a TTY.
    env.set(NON_INTERACTIVE_VAR, "1");
    assert!(!ctx.is_interactive(true));

    // Empty ORD_NON_INTERACTIVE="" is treated as unset (matching NO_COLOR).
    env.set(NON_INTERACTIVE_VAR, "");
    assert!(ctx.is_interactive(true));
    env.remove(NON_INTERACTIVE_VAR);

    // Explicit agent credentials disable interactivity on a TTY.
    let agent_ctx = ctx
        .clone()
        .with_agent_credentials(AgentCredentials::from_str_pair("00112233", "secret-key"));
    assert!(agent_ctx.in_agent_run());
    assert!(!agent_ctx.is_interactive(true));

    // ORD_AGENT_RUN / ORD_AGENT_KEY env vars disable interactivity on a TTY.
    env.set(AGENT_RUN_VAR, "00112233");
    assert!(ctx.in_agent_run());
    assert!(!ctx.is_interactive(true));

    // Explicit device-only credentials ignore process-global agent env vars.
    let device_ctx = ctx.clone().without_agent_credentials();
    assert!(!device_ctx.in_agent_run());
    assert!(device_ctx.is_interactive(true));

    env.remove(AGENT_RUN_VAR);
    env.set(AGENT_KEY_VAR, "secret-key");
    assert!(ctx.in_agent_run());
    assert!(!ctx.is_interactive(true));
    env.remove(AGENT_KEY_VAR);

    assert!(ctx.is_interactive(true));
}
