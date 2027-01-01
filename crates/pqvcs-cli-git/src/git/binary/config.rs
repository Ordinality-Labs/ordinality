//! Git configuration read/write helpers backed by the shared [`Git`] binary
//! wrapper, honoring `ORD_GIT`, thread-local overrides, `PATHEXT`,
//! [`HOOKS_OVERRIDE`], and [`super::REMOVED_ENVIRONMENT`] scrubbing.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use pqvcs_cli_core::helpers::strip_windows_verbatim_prefix;
use pqvcs_cli_core::CliError;

use super::{
    cut_stderr, execute, git_error, scrub_environment, selected_executable, spawn_command, Git,
    HOOKS_OVERRIDE,
};

impl Git {
    /// Resolves the configured Git executable (honoring thread-local overrides,
    /// `ORD_GIT`, and `PATH`/`PATHEXT`), returning a Git unavailability error
    /// if no usable executable can be found.
    pub fn require_executable() -> Result<PathBuf, CliError> {
        selected_executable().ok_or_else(|| crate::git::git_unavailable_error("git not found"))
    }

    /// Reads a single Git configuration value via `git config [--global] --get <key>`
    /// using the resolved Git executable, [`HOOKS_OVERRIDE`],
    /// [`pqvcs_cli_core::env::apply_to_command`], and
    /// [`super::REMOVED_ENVIRONMENT`] scrubbing.
    ///
    /// Returns `Ok(None)` when the key is unset (exit code 1 with empty stderr)
    /// or its trimmed value is empty. Fails with a Git unavailability error
    /// when `ORD_GIT` or `PATH` does not resolve to an executable Git binary.
    pub fn config_get(cwd: &Path, global: bool, key: &str) -> Result<Option<String>, CliError> {
        let exe = Self::require_executable()?;
        let mut command = Command::new(&exe);
        command.args(["-c", HOOKS_OVERRIDE]).arg("config");
        if global {
            command.arg("--global");
        } else {
            let cwd = strip_windows_verbatim_prefix(cwd);
            command.current_dir(cwd.as_ref());
        }
        command
            .args(["--get", key])
            .stdin(pqvcs_cli_core::executable::null_stdin())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        pqvcs_cli_core::env::apply_to_command(&mut command);
        scrub_environment(&mut command);

        let child =
            spawn_command(&mut command).map_err(|e| git_error("config", None, e.to_string()))?;
        let output = child
            .wait_with_output()
            .map_err(|e| git_error("config", None, e.to_string()))?;
        if output.status.code() == Some(1) && output.stderr.is_empty() {
            return Ok(None);
        }
        if !output.status.success() {
            return Err(git_error(
                "config",
                output.status.code(),
                String::from_utf8_lossy(cut_stderr(&output.stderr)).into_owned(),
            ));
        }
        let text = String::from_utf8(output.stdout)
            .map_err(|_| CliError::GitData("git config --get returned non-UTF-8 output"))?;
        let trimmed = text.trim();
        if trimmed.is_empty() {
            Ok(None)
        } else {
            Ok(Some(trimmed.to_owned()))
        }
    }

    /// Sets a single Git configuration value via `git config [--global] <key> <value>`
    /// using the resolved Git executable, [`HOOKS_OVERRIDE`],
    /// [`pqvcs_cli_core::env::apply_to_command`], and
    /// [`super::REMOVED_ENVIRONMENT`] scrubbing.
    pub fn config_set(cwd: &Path, global: bool, key: &str, value: &str) -> Result<(), CliError> {
        let exe = Self::require_executable()?;
        let mut command = Command::new(&exe);
        command.args(["-c", HOOKS_OVERRIDE]).arg("config");
        if global {
            command.arg("--global");
        } else {
            let cwd = strip_windows_verbatim_prefix(cwd);
            command.current_dir(cwd.as_ref());
        }
        command
            .args([key, value])
            .stdin(pqvcs_cli_core::executable::null_stdin())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        pqvcs_cli_core::env::apply_to_command(&mut command);
        scrub_environment(&mut command);

        let name = format!("config {key}");
        execute(command, &name, b"").map(|_| ())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
