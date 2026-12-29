//! Shared fail-closed approval gate and capability token for remote-mutating
//! actions executed inside delegated `ord agent` runs.

use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

use pqvcs_cli_core::prefs::{LayeredPreferences, PrefKey, RemoteActionsPolicy};

use crate::error::CliError;
use crate::run_context::RunContext;

/// Capability token proving that remote mutation approval has been evaluated
/// and granted for the current run.
///
/// Instances can only be constructed inside [`crate::remote_gate`] (via
/// [`RunContext::authorize_remote_action`],
/// [`RunContext::authorize_remote_action_for_signer`],
/// [`RunContext::authorize_remote_action_with_io`], or
/// [`require_remote_action_approval*`]), ensuring that mutating forge, Git
/// push, and hosted upload boundaries fail closed at compile time unless
/// remote action policy has been checked.
#[derive(Debug)]
#[must_use = "RemoteActionApproval must be passed to the mutating remote boundary"]
pub struct RemoteActionApproval {
    _private: (),
}

impl RemoteActionApproval {
    const fn granted() -> Self {
        Self { _private: () }
    }
}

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

impl RunContext {
    /// Evaluates `agent.remote_actions` for an agent run and issues a
    /// [`RemoteActionApproval`] capability token.
    ///
    /// Returns an approval token immediately without reading preferences or
    /// prompting when this context is not inside an agent run
    /// ([`Self::in_agent_run`] is `false`).
    pub fn authorize_remote_action(
        &self,
        repo_dir: Option<&Path>,
        action: &str,
        details: &str,
    ) -> Result<RemoteActionApproval, CliError> {
        self.authorize_remote_action_for_signer(repo_dir, false, action, details)
    }

    /// Evaluates `agent.remote_actions` for an agent run or agent signer and
    /// issues a [`RemoteActionApproval`] capability token.
    ///
    /// Returns an approval token immediately without reading preferences or
    /// prompting when neither [`Self::in_agent_run`] nor `signer_is_agent` is
    /// `true`.
    pub fn authorize_remote_action_for_signer(
        &self,
        repo_dir: Option<&Path>,
        signer_is_agent: bool,
        action: &str,
        details: &str,
    ) -> Result<RemoteActionApproval, CliError> {
        if !self.in_agent_run() && !signer_is_agent {
            return Ok(RemoteActionApproval::granted());
        }
        require_remote_action_approval(self, repo_dir, action, details)
    }

    /// Testable core of [`Self::authorize_remote_action_for_signer`] with
    /// explicit policy, I/O streams, and terminal state.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_remote_action_with_io(
        &self,
        policy: RemoteActionsPolicy,
        signer_is_agent: bool,
        action: &str,
        details: &str,
        input: &mut dyn BufRead,
        output: &mut dyn Write,
        stdin_is_terminal: bool,
    ) -> Result<RemoteActionApproval, CliError> {
        if !self.in_agent_run() && !signer_is_agent {
            return Ok(RemoteActionApproval::granted());
        }
        require_remote_action_approval_with_io(
            self,
            policy,
            action,
            details,
            input,
            output,
            stdin_is_terminal,
        )
    }
}

/// Enforces `agent.remote_actions` before an external remote mutation runs
/// inside a delegated agent session and returns a [`RemoteActionApproval`]
/// capability token on success.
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
) -> Result<RemoteActionApproval, CliError> {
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
) -> Result<RemoteActionApproval, CliError> {
    match policy {
        RemoteActionsPolicy::Allow => Ok(RemoteActionApproval::granted()),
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
) -> Result<RemoteActionApproval, CliError> {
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
        "y" | "yes" => Ok(RemoteActionApproval::granted()),
        _ => Err(CliError::AgentRemoteActionBlocked {
            action: action.to_owned(),
            policy: RemoteActionsPolicy::Prompt.as_str().to_owned(),
            reason: "operator declined remote action".to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests;
