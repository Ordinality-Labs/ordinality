use super::*;
use crate::env::EnvGuard;
use crate::keys::{AgentCredentials, AGENT_KEY_VAR, AGENT_RUN_VAR};
use crate::term::Presentation;
use pqvcs_cli_runtime::run_context::NON_INTERACTIVE_VAR;

#[test]
fn interactive_rebase_entry_points_block_non_interactive_even_with_editor() {
    let mut env = EnvGuard::new();
    env.remove(NON_INTERACTIVE_VAR);
    env.remove(AGENT_RUN_VAR);
    env.remove(AGENT_KEY_VAR);
    env.set("EDITOR", "false");
    env.set("VISUAL", "false");

    let base_ctx = RunContext::without_directory(Presentation::plain());
    let agent_ctx = base_ctx
        .clone()
        .with_agent_credentials(AgentCredentials::from_str_pair("00112233", "secret-key"));

    let base_args = RebaseArgs {
        revision: None,
        source: None,
        branch: None,
        destination: Vec::new(),
        insert_after: None,
        insert_before: None,
        interactive: true,
        base: Some("main".to_owned()),
        exec: Vec::new(),
        continue_rebase: false,
        abort: false,
        force: false,
        dry_run: false,
        no_reuse_resolutions: false,
    };
    let dest_args = RebaseArgs {
        revision: None,
        source: Some("@-".to_owned()),
        branch: None,
        destination: vec!["main".to_owned()],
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

    for (label, ctx, env_val) in [
        (
            "--non-interactive",
            base_ctx.clone().with_non_interactive(true),
            None,
        ),
        ("ORD_NON_INTERACTIVE=1", base_ctx.clone(), Some("1")),
        ("active agent run", agent_ctx, None),
    ] {
        if let Some(v) = env_val {
            env.set(NON_INTERACTIVE_VAR, v);
        }
        let err = super::super::rebase::interactive::rebase_interactive_with_terminal(
            &base_args, &ctx, true,
        )
        .unwrap_err();
        assert!(
            matches!(err, CliError::InteractiveRequired { .. }),
            "rebase -i <base> under {label}: {err:?}"
        );

        let err = super::super::rebase::interactive::rebase_interactive_with_terminal(
            &dest_args, &ctx, true,
        )
        .unwrap_err();
        assert!(
            matches!(err, CliError::InteractiveRequired { .. }),
            "rebase -i -d <dest> under {label}: {err:?}"
        );
        env.remove(NON_INTERACTIVE_VAR);
    }
}
