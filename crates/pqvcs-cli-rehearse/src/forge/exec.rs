//! Shared subprocess execution helper for external forge CLIs (`gh`, `glab`, `tea`, `az`).

use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};

use crate::display::escape;
use crate::error::CliError;

/// Maximum number of raw stderr bytes preserved from a failed forge CLI invocation.
pub(crate) const MAX_FORGE_STDERR_BYTES: usize = 4096;

/// Runs a forge CLI executable with non-interactive stdio, optional extra
/// environment variables, and an optional working directory override.
pub(crate) fn run_forge_cli(
    exe_env: &str,
    default_exe: &str,
    args: &[String],
    extra_env: &[(&str, &str)],
    working_dir: Option<&Path>,
) -> Result<String, CliError> {
    let exe = crate::env::var_os(exe_env).unwrap_or_else(|| default_exe.into());
    let mut command = Command::new(exe);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (key, value) in extra_env {
        command.env(key, value);
    }
    crate::env::apply_to_command(&mut command);
    if let Some(dir) = working_dir {
        command.current_dir(dir);
    }
    let output = command.output().map_err(|error| {
        CliError::Forge(format!(
            "{default_exe} could not be started: {}",
            escape(error.to_string().as_bytes())
        ))
    })?;
    if !output.status.success() {
        return Err(format_forge_command_failure(
            default_exe,
            output.status,
            &output.stderr,
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Formats a failed external forge CLI invocation (`gh`/`glab`/`tea`/`az`),
/// preserving the exit status and bounded, control-escaped multi-line stderr.
pub(crate) fn format_forge_command_failure(
    tool: &str,
    status: ExitStatus,
    stderr: &[u8],
) -> CliError {
    let exit_desc = match status.code() {
        Some(code) => format!("exit status {code}"),
        None => "terminated by signal".to_owned(),
    };
    let truncated = stderr.len() > MAX_FORGE_STDERR_BYTES;
    let slice = stderr.get(..MAX_FORGE_STDERR_BYTES).unwrap_or(stderr);
    let mut lines = Vec::new();
    for raw_line in slice.split(|&b| b == b'\n') {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        let trimmed = trim_ascii_spaces(line);
        if !trimmed.is_empty() {
            lines.push(escape(trimmed));
        }
    }
    let detail = if lines.is_empty() {
        "no error output".to_owned()
    } else if truncated {
        format!("{} ... (stderr truncated)", lines.join(" | "))
    } else {
        lines.join(" | ")
    };
    CliError::Forge(format!("{tool} failed ({exit_desc}): {detail}"))
}

fn trim_ascii_spaces(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&b| !matches!(b, b' ' | b'\t'))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|&b| !matches!(b, b' ' | b'\t'))
        .map_or(start, |idx| idx.saturating_add(1));
    bytes.get(start..end).unwrap_or(&[])
}
