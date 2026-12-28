use super::*;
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

#[test]
fn require_interactive_and_confirm_yes_no_gate_all_non_interactive_modes() {
    let mut env = EnvGuard::new();
    env.remove(NON_INTERACTIVE_VAR);
    env.remove(AGENT_RUN_VAR);
    env.remove(AGENT_KEY_VAR);

    let ctx = RunContext::without_directory(Presentation::plain());
    assert!(ctx.require_interactive(true, "ord test").is_ok());

    let err = ctx.require_interactive(false, "ord test").unwrap_err();
    assert!(matches!(err, CliError::Editor(ref m) if m.contains("interactive terminal")));

    let non_interactive = ctx.clone().with_non_interactive(true);
    let err = non_interactive
        .require_interactive(true, "ord test")
        .unwrap_err();
    assert!(matches!(err, CliError::Editor(ref m) if m.contains("non-interactive")));

    env.set(NON_INTERACTIVE_VAR, "1");
    let err = ctx.require_interactive(true, "ord test").unwrap_err();
    assert!(matches!(err, CliError::Editor(_)));
    env.remove(NON_INTERACTIVE_VAR);

    let agent_ctx = ctx
        .clone()
        .with_agent_credentials(AgentCredentials::from_str_pair("00112233", "secret-key"));
    let err = agent_ctx.require_interactive(true, "ord test").unwrap_err();
    assert!(matches!(err, CliError::Editor(_)));

    // confirm_yes_no_with_io: --yes bypasses all checks without touching I/O.
    let mut out = Vec::new();
    let mut empty = io::Cursor::new(Vec::<u8>::new());
    assert!(non_interactive
        .confirm_yes_no_with_io(true, false, "Proceed? [y/N] ", &mut empty, &mut out)
        .unwrap());
    assert!(out.is_empty());

    // Non-TTY, --json, --non-interactive, ORD_NON_INTERACTIVE=1, and agent run all return NeedsYes.
    for (case_ctx, tty) in [
        (ctx.clone(), false),
        (ctx.clone().with_json(true), true),
        (non_interactive.clone(), true),
        (agent_ctx.clone(), true),
    ] {
        let err = case_ctx
            .confirm_yes_no_with_io(false, tty, "Proceed? [y/N] ", &mut empty, &mut out)
            .unwrap_err();
        assert!(matches!(err, CliError::NeedsYes), "{err:?}");
    }

    env.set(NON_INTERACTIVE_VAR, "1");
    let err = ctx
        .confirm_yes_no_with_io(false, true, "Proceed? [y/N] ", &mut empty, &mut out)
        .unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");
    env.remove(NON_INTERACTIVE_VAR);

    // Interactive TTY accepts y/yes and rejects n/empty.
    for (reply, expected) in [
        ("y\n", true),
        ("YES\n", true),
        ("n\n", false),
        ("\n", false),
    ] {
        let mut input = io::Cursor::new(reply.as_bytes());
        let mut prompt_out = Vec::new();
        let accepted = ctx
            .confirm_yes_no_with_io(false, true, "Proceed? [y/N] ", &mut input, &mut prompt_out)
            .unwrap();
        assert_eq!(accepted, expected, "reply={reply:?}");
        assert_eq!(prompt_out, b"Proceed? [y/N] ");
    }
}
