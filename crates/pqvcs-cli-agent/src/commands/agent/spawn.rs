//! Child process spawning for `ord agent`.

use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::process::Child;

use pqvcs_cli_core::keys::AGENT_ON_SCOPE_VIOLATION_VAR;
use pqvcs_kernel::crypto::SecretKey;

use crate::error::CliError;
use crate::keys::{AGENT_KEY_VAR, AGENT_RUN_VAR};
use crate::prefs::ScopeViolationAction;

/// Spawns the wrapped agent child process with its run ID, ephemeral agent key,
/// and scope-violation policy in its environment.
pub(super) fn spawn_child(
    program: impl AsRef<OsStr>,
    operands: &[OsString],
    run: &[u8; 16],
    secret: SecretKey,
    child_dir: Option<&Path>,
    on_scope_violation: ScopeViolationAction,
) -> Result<Child, CliError> {
    let program = program.as_ref();
    let secret_text = secret.to_text()?;
    let mut cmd = crate::executable::command_for_script(program, child_dir)
        .map_err(|e| CliError::io(Path::new(program), e))?;
    let action = match on_scope_violation {
        ScopeViolationAction::Revert => "revert",
        ScopeViolationAction::Keep => "keep",
    };
    cmd.args(operands)
        .env(AGENT_RUN_VAR, hex::encode(run))
        .env(AGENT_KEY_VAR, secret_text.as_str())
        .env(AGENT_ON_SCOPE_VIOLATION_VAR, action);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        cmd.process_group(0);
    }
    cmd.spawn().map_err(|e| CliError::io(Path::new(program), e))
}
