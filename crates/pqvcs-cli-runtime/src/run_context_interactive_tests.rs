use crate::env::EnvGuard;
use crate::keys::{AgentCredentials, AGENT_KEY_VAR, AGENT_RUN_VAR};
use crate::run_context::{RunContext, NON_INTERACTIVE_VAR};
use crate::term::Presentation;
use crate::CliError;

#[test]
fn shared_interactive_guards_enforce_non_interactive_env_and_agent_runs() {
    let mut env = EnvGuard::new();
    env.remove(NON_INTERACTIVE_VAR);
    env.remove(AGENT_RUN_VAR);
    env.remove(AGENT_KEY_VAR);

    let ctx = RunContext::without_directory(Presentation::plain());
    let agent_ctx = ctx
        .clone()
        .with_agent_credentials(AgentCredentials::from_str_pair("00112233", "secret-key"));

    assert!(!ctx.is_non_interactive_enforced());
    assert!(ctx
        .clone()
        .with_non_interactive(true)
        .is_non_interactive_enforced());
    assert!(agent_ctx.is_non_interactive_enforced());

    let hint = "omit '-p'/'--patch' or pass explicit file paths to restore non-interactively";
    assert!(ctx
        .require_interactive_patch("ord restore", true, hint)
        .is_ok());

    for (case_ctx, tty) in [
        (ctx.clone(), false),
        (ctx.clone().with_non_interactive(true), true),
        (agent_ctx.clone(), true),
    ] {
        let err = case_ctx
            .require_interactive_patch("ord restore", tty, hint)
            .unwrap_err();
        assert_eq!(err.stable_kind(), "interactive_required");
        let diag = err.diagnostic();
        assert_eq!(diag.hint.as_deref(), Some(hint));
        let rendered = diag.render_terminal();
        assert!(!rendered.contains("VISUAL"), "{rendered}");
        assert!(!rendered.contains("EDITOR"), "{rendered}");
        assert!(!rendered.contains("-m "), "{rendered}");
    }

    env.set(NON_INTERACTIVE_VAR, "1");
    assert!(ctx.is_non_interactive_enforced());
    let err = ctx
        .require_interactive_patch("ord restore", true, hint)
        .unwrap_err();
    assert_eq!(err.stable_kind(), "interactive_required");
    assert!(matches!(
        ctx.require_interactive_confirmation(false, true),
        Err(CliError::NeedsYes)
    ));
    env.remove(NON_INTERACTIVE_VAR);

    // Confirmation guard honors yes, --json, TTY, --non-interactive, and agent run.
    assert!(ctx.require_interactive_confirmation(true, false).is_ok());
    assert!(ctx.require_interactive_confirmation(false, true).is_ok());
    assert!(matches!(
        ctx.require_interactive_confirmation(false, false),
        Err(CliError::NeedsYes)
    ));
    assert!(matches!(
        ctx.clone()
            .with_json(true)
            .require_interactive_confirmation(false, true),
        Err(CliError::NeedsYes)
    ));
    assert!(matches!(
        ctx.clone()
            .with_non_interactive(true)
            .require_interactive_confirmation(false, true),
        Err(CliError::NeedsYes)
    ));
    assert!(matches!(
        agent_ctx.require_interactive_confirmation(false, true),
        Err(CliError::NeedsYes)
    ));
}
