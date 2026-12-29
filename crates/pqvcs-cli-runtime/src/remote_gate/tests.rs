use std::io::Cursor;

use crate::env::EnvGuard;
use crate::term::Presentation;

use super::require_remote_action_approval_with_io;
use crate::run_context::RunContext;
use pqvcs_cli_core::prefs::RemoteActionsPolicy;

fn agent_ctx() -> RunContext {
    RunContext::without_directory(Presentation::plain()).with_agent_credentials(
        pqvcs_cli_core::keys::AgentCredentials::from_str_pair("00112233", "secret-key"),
    )
}

fn non_agent_ctx() -> RunContext {
    RunContext::without_directory(Presentation::plain()).without_agent_credentials()
}

#[test]
fn non_agent_run_grants_capability_token_immediately_without_prompt() {
    let ctx = non_agent_ctx();
    let mut input = Cursor::new(b"");
    let mut out = Vec::new();
    let _approval = ctx
        .authorize_remote_action_with_io(
            RemoteActionsPolicy::Deny,
            false,
            "ord git push",
            "remote: origin",
            &mut input,
            &mut out,
            false,
        )
        .expect("non-agent run should receive capability token immediately");
    assert!(out.is_empty());
}

#[test]
fn agent_signer_enforces_policy_even_without_agent_env() {
    let ctx = non_agent_ctx();
    let mut input = Cursor::new(b"");
    let mut out = Vec::new();
    let err = ctx
        .authorize_remote_action_with_io(
            RemoteActionsPolicy::Deny,
            true,
            "ord git push",
            "remote: origin",
            &mut input,
            &mut out,
            true,
        )
        .expect_err("agent signer must enforce deny policy");
    assert_eq!(err.stable_kind(), "agent_remote_action_blocked");
    assert!(out.is_empty());
}

#[test]
fn allow_policy_succeeds_without_prompt() {
    let ctx = agent_ctx();
    let mut input = Cursor::new(b"");
    let mut out = Vec::new();
    let _approval = require_remote_action_approval_with_io(
        &ctx,
        RemoteActionsPolicy::Allow,
        "ord git push",
        "remote: origin",
        &mut input,
        &mut out,
        false,
    )
    .expect("allow policy should succeed");
    assert!(out.is_empty());
}

#[test]
fn deny_policy_blocks_even_on_interactive_tty() {
    let mut env = EnvGuard::new();
    env.remove(crate::run_context::NON_INTERACTIVE_VAR);
    let ctx = agent_ctx();
    let mut input = Cursor::new(b"y\n");
    let mut out = Vec::new();
    let err = require_remote_action_approval_with_io(
        &ctx,
        RemoteActionsPolicy::Deny,
        "ord git push",
        "remote: origin",
        &mut input,
        &mut out,
        true,
    )
    .expect_err("deny policy must block");
    assert_eq!(err.stable_kind(), "agent_remote_action_blocked");
    assert!(out.is_empty());
}

#[test]
fn prompt_policy_fails_closed_when_non_interactive_or_non_tty_or_json() {
    let mut env = EnvGuard::new();
    env.remove(crate::run_context::NON_INTERACTIVE_VAR);
    let ctx = agent_ctx();

    // Non-TTY fails closed.
    let mut input = Cursor::new(b"y\n");
    let mut out = Vec::new();
    let err = require_remote_action_approval_with_io(
        &ctx,
        RemoteActionsPolicy::Prompt,
        "ord pr merge",
        "PR #42 in org/repo",
        &mut input,
        &mut out,
        false,
    )
    .expect_err("non-tty must fail closed");
    assert_eq!(err.stable_kind(), "agent_remote_action_blocked");

    // ORD_NON_INTERACTIVE=1 fails closed even on TTY.
    env.set(crate::run_context::NON_INTERACTIVE_VAR, "1");
    let mut input = Cursor::new(b"y\n");
    let mut out = Vec::new();
    let err = require_remote_action_approval_with_io(
        &ctx,
        RemoteActionsPolicy::Prompt,
        "ord pr create",
        "repo: org/repo",
        &mut input,
        &mut out,
        true,
    )
    .expect_err("ORD_NON_INTERACTIVE must fail closed");
    assert_eq!(err.stable_kind(), "agent_remote_action_blocked");
    env.remove(crate::run_context::NON_INTERACTIVE_VAR);

    // --json fails closed even on TTY.
    let json_ctx = RunContext::without_directory(Presentation::json()).with_agent_credentials(
        pqvcs_cli_core::keys::AgentCredentials::from_str_pair("00112233", "secret-key"),
    );
    let mut input = Cursor::new(b"y\n");
    let mut out = Vec::new();
    let err = require_remote_action_approval_with_io(
        &json_ctx,
        RemoteActionsPolicy::Prompt,
        "ord git push",
        "remote: origin",
        &mut input,
        &mut out,
        true,
    )
    .expect_err("--json must fail closed");
    assert_eq!(err.stable_kind(), "agent_remote_action_blocked");
}

#[test]
fn prompt_policy_interactive_accept_and_decline() {
    let mut env = EnvGuard::new();
    env.remove(crate::run_context::NON_INTERACTIVE_VAR);
    let ctx = agent_ctx();

    for accepted in [b"y\n".as_slice(), b"YES\n".as_slice()] {
        let mut input = Cursor::new(accepted);
        let mut out = Vec::new();
        let _approval = require_remote_action_approval_with_io(
            &ctx,
            RemoteActionsPolicy::Prompt,
            "ord git push",
            "remote: origin",
            &mut input,
            &mut out,
            true,
        )
        .expect("explicit yes should approve");
        let text = String::from_utf8(out).expect("utf-8 prompt");
        assert!(text.contains("ord git push"));
        assert!(text.contains("remote: origin"));
    }

    for rejected in [b"n\n".as_slice(), b"\n".as_slice(), b"".as_slice()] {
        let mut input = Cursor::new(rejected);
        let mut out = Vec::new();
        let err = require_remote_action_approval_with_io(
            &ctx,
            RemoteActionsPolicy::Prompt,
            "ord pr merge",
            "PR #7",
            &mut input,
            &mut out,
            true,
        )
        .expect_err("non-yes or EOF must fail closed");
        assert_eq!(err.stable_kind(), "agent_remote_action_blocked");
    }
}
