//! Hook-enabled Git invocation helpers extracted from `binary.rs`.

use std::ffi::OsStr;
use std::process::{Command, Stdio};

use pqvcs_cli_core::error::CliError;

use super::{
    command_name, execute, git_error, prefixed_os, scrub_environment,
    scrub_environment_interactive, spawn_command, Git, HOOKS_OVERRIDE,
};

pub(super) fn execute_configured(
    mut command: Command,
    args: &[&OsStr],
    stdin: &[u8],
) -> Result<Vec<u8>, CliError> {
    command
        .stdin(if stdin.is_empty() {
            pqvcs_cli_core::executable::null_stdin()
        } else {
            Stdio::piped()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let name = command_name(args);
    execute(command, &name, stdin)
}

impl Git {
    /// Runs one interactive Git command (specifically `ord git push` when push
    /// hooks are enabled) with inherited stdio and [`super::REMOVED_ENVIRONMENT`]
    /// scrubbing, omitting [`super::HOOKS_OVERRIDE`] so repository hooks such as
    /// `pre-push` and `git-lfs pre-push` execute normally, and setting
    /// `GIT_TERMINAL_PROMPT=0` whenever `allow_prompts` is `false`.
    pub fn run_interactive_with_hooks(
        &self,
        args: &[&OsStr],
        allow_prompts: bool,
    ) -> Result<(), CliError> {
        self.run_interactive_inner(args, allow_prompts, true)
    }

    /// Like [`Git::run_interactive`], but captures the child Git process's
    /// stdout and stderr and forwards them into `stdout` and `stderr` writers.
    ///
    /// Used when the CLI runs in-process with buffered output sinks so tests
    /// observing passthrough output (e.g. remote fetch/push banners or
    /// `git submodule status`) receive it without spawning an `ord` subprocess.
    pub fn run_interactive_to(
        &self,
        args: &[&OsStr],
        allow_prompts: bool,
        allow_hooks: bool,
        stdout: &mut dyn std::io::Write,
        stderr: &mut dyn std::io::Write,
    ) -> Result<(), CliError> {
        #[cfg(any(test, debug_assertions))]
        if let Some(output) = super::test_hook::try_intercept(args) {
            if !output.stdout.is_empty() {
                let _ = stdout.write_all(&output.stdout);
                let _ = stdout.flush();
            }
            if !output.stderr.is_empty() {
                let _ = stderr.write_all(&output.stderr);
                let _ = stderr.flush();
            }
            if output.exit_code != 0 {
                let name = command_name(args);
                return Err(git_error(
                    &name,
                    Some(output.exit_code),
                    "see Git output above",
                ));
            }
            return Ok(());
        }
        let mut command = Command::new(&self.exe);
        command
            .arg(prefixed_os("--git-dir=", &self.git_dir))
            .arg(prefixed_os("--work-tree=", &self.work_tree));
        if !allow_hooks {
            command.args(["-c", HOOKS_OVERRIDE]);
        }
        command
            .args(args)
            .current_dir(&self.work_tree)
            .stdin(pqvcs_cli_core::executable::null_stdin())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        pqvcs_cli_core::env::apply_to_command(&mut command);
        scrub_environment_interactive(&mut command, allow_prompts);
        let name = command_name(args);
        let child =
            spawn_command(&mut command).map_err(|e| git_error(&name, None, e.to_string()))?;
        let output = child
            .wait_with_output()
            .map_err(|e| git_error(&name, None, e.to_string()))?;
        if !output.stdout.is_empty() {
            let _ = stdout.write_all(&output.stdout);
            let _ = stdout.flush();
        }
        if !output.stderr.is_empty() {
            let _ = stderr.write_all(&output.stderr);
            let _ = stderr.flush();
        }
        if !output.status.success() {
            return Err(git_error(
                &name,
                output.status.code(),
                "see Git output above",
            ));
        }
        Ok(())
    }

    /// Like [`Git::run_clone_interactive`], but captures stdout and stderr into
    /// `stdout` and `stderr` writers when the CLI runs in-process with buffered
    /// output sinks.
    pub fn run_clone_interactive_to(
        &self,
        cwd: &std::path::Path,
        args: &[&OsStr],
        allow_prompts: bool,
        stdout: &mut dyn std::io::Write,
        stderr: &mut dyn std::io::Write,
    ) -> Result<(), CliError> {
        let mut command = Command::new(&self.exe);
        command
            .args(["-c", HOOKS_OVERRIDE])
            .args(args)
            .current_dir(cwd)
            .stdin(pqvcs_cli_core::executable::null_stdin())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        pqvcs_cli_core::env::apply_to_command(&mut command);
        scrub_environment_interactive(&mut command, allow_prompts);
        let name = command_name(args);
        let child =
            spawn_command(&mut command).map_err(|e| git_error(&name, None, e.to_string()))?;
        let output = child
            .wait_with_output()
            .map_err(|e| git_error(&name, None, e.to_string()))?;
        if !output.stdout.is_empty() {
            let _ = stdout.write_all(&output.stdout);
            let _ = stdout.flush();
        }
        if !output.stderr.is_empty() {
            let _ = stderr.write_all(&output.stderr);
            let _ = stderr.flush();
        }
        if !output.status.success() {
            return Err(git_error(
                &name,
                output.status.code(),
                "see Git output above",
            ));
        }
        Ok(())
    }

    /// Runs one Git command without inheriting stdio, keeping repository hooks
    /// enabled (unlike [`Git::run`], which passes `core.hooksPath=/dev/null`).
    /// Used by `ord git push --json` when opt-in `pre-push` hooks are active so
    /// Git output cannot pollute stdout.
    pub fn run_with_hooks(&self, args: &[&OsStr], stdin: &[u8]) -> Result<Vec<u8>, CliError> {
        #[cfg(any(test, debug_assertions))]
        if let Some(output) = super::test_hook::try_intercept(args) {
            if output.exit_code != 0 {
                let name = command_name(args);
                return Err(git_error(
                    &name,
                    Some(output.exit_code),
                    String::from_utf8_lossy(super::cut_stderr(&output.stderr)).into_owned(),
                ));
            }
            return Ok(output.stdout);
        }
        let mut command = Command::new(&self.exe);
        command
            .arg(prefixed_os("--git-dir=", &self.git_dir))
            .arg(prefixed_os("--work-tree=", &self.work_tree))
            .args(args)
            .current_dir(&self.work_tree)
            .stdin(if stdin.is_empty() {
                pqvcs_cli_core::executable::null_stdin()
            } else {
                Stdio::piped()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        pqvcs_cli_core::env::apply_to_command(&mut command);
        scrub_environment(&mut command);
        let name = command_name(args);
        execute(command, &name, stdin)
    }
}
