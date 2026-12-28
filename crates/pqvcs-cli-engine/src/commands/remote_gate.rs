//! Shared fail-closed approval gate for remote push and pull request actions
//! executed inside delegated `ord agent` runs.

use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use crate::commands::RunContext;
use crate::error::CliError;
use crate::prefs::{LayeredPreferences, PrefKey, RemoteActionsPolicy};

/// Resolves the effective `agent.remote_actions` policy across built-in
/// default (`prompt`), user-global preferences, and repository-local
/// preferences.
pub fn resolve_remote_actions_policy(
    layered: &LayeredPreferences,
) -> Result<RemoteActionsPolicy, CliError> {
    let mut policy = RemoteActionsPolicy::DEFAULT;
    if let Some(val) = layered.global().get(&PrefKey::AgentRemoteActions) {
        policy = RemoteActionsPolicy::parse_pref("agent.remote_actions", val)?;
    }
    if let Some(val) = layered.local().get(&PrefKey::AgentRemoteActions) {
        policy = RemoteActionsPolicy::parse_pref("agent.remote_actions", val)?;
    }
    Ok(policy)
}

/// Enforces `agent.remote_actions` before an external remote mutation runs
/// inside a delegated agent session.
///
/// - `allow`: permits the action without prompting.
/// - `deny`: fails closed with [`CliError::AgentRemoteActionBlocked`].
/// - `prompt`: prompts the operator on an interactive terminal and requires
///   explicit `y`/`yes` confirmation; fails closed in non-interactive, piped,
///   or `--json` modes.
pub fn require_remote_action_approval(
    ctx: &RunContext,
    repo_dir: Option<&Path>,
    action: &str,
    details: &str,
) -> Result<(), CliError> {
    let layered = ctx.layered_preferences(repo_dir)?;
    let policy = resolve_remote_actions_policy(&layered)?;
    let stdin_is_terminal = io::stdin().is_terminal();
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let mut output = ctx.stderr_writer();
    require_remote_action_approval_with_io(
        ctx,
        policy,
        action,
        details,
        &mut input,
        &mut output,
        stdin_is_terminal,
    )
}

/// Testable core of [`require_remote_action_approval`] with explicit I/O and
/// terminal state.
pub fn require_remote_action_approval_with_io(
    ctx: &RunContext,
    policy: RemoteActionsPolicy,
    action: &str,
    details: &str,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
    stdin_is_terminal: bool,
) -> Result<(), CliError> {
    match policy {
        RemoteActionsPolicy::Allow => Ok(()),
        RemoteActionsPolicy::Deny => Err(CliError::AgentRemoteActionBlocked {
            action: action.to_owned(),
            policy: policy.as_str().to_owned(),
            reason: "remote actions are denied by policy".to_owned(),
        }),
        RemoteActionsPolicy::Prompt => {
            if !ctx.can_prompt_operator(stdin_is_terminal) {
                return Err(CliError::AgentRemoteActionBlocked {
                    action: action.to_owned(),
                    policy: policy.as_str().to_owned(),
                    reason:
                        "interactive confirmation is required but stdin is not an interactive terminal or non-interactive mode is active"
                            .to_owned(),
                });
            }
            prompt_for_approval(action, details, input, output)
        }
    }
}

fn prompt_for_approval(
    action: &str,
    details: &str,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
) -> Result<(), CliError> {
    let prompt_text = format!(
        "Agent run requests remote action: {action}\n  {details}\nApprove remote action? [y/N] "
    );
    output
        .write_all(prompt_text.as_bytes())
        .and_then(|()| output.flush())
        .map_err(|source| CliError::Io {
            path: PathBuf::from("<standard error>"),
            source,
        })?;

    let mut answer = String::new();
    let bytes_read = input
        .read_line(&mut answer)
        .map_err(|source| CliError::Io {
            path: PathBuf::from("<standard input>"),
            source,
        })?;
    if bytes_read == 0 {
        return Err(CliError::AgentRemoteActionBlocked {
            action: action.to_owned(),
            policy: RemoteActionsPolicy::Prompt.as_str().to_owned(),
            reason: "operator declined (end of input)".to_owned(),
        });
    }
    match answer.trim().to_ascii_lowercase().as_str() {
        "y" | "yes" => Ok(()),
        _ => Err(CliError::AgentRemoteActionBlocked {
            action: action.to_owned(),
            policy: RemoteActionsPolicy::Prompt.as_str().to_owned(),
            reason: "operator declined remote action".to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests;
