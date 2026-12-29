//! Hook-enabled Git invocation helpers extracted from `binary.rs`.

use std::ffi::OsStr;
use std::process::{Command, Stdio};

use pqvcs_cli_core::error::CliError;

use super::{command_name, execute, prefixed_os, scrub_environment, Git};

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

    /// Runs one Git command without inheriting stdio, keeping repository hooks
    /// enabled (unlike [`Git::run`], which passes `core.hooksPath=/dev/null`).
    /// Used by `ord git push --json` when opt-in `pre-push` hooks are active so
    /// Git output cannot pollute stdout.
    pub fn run_with_hooks(&self, args: &[&OsStr], stdin: &[u8]) -> Result<Vec<u8>, CliError> {
        let mut command = Command::new(&self.exe);
        command
            .arg(prefixed_os("--git-dir=", &self.git_dir))
            .arg(prefixed_os("--work-tree=", &self.work_tree))
            .args(args)
            .current_dir(&self.work_tree)
            .stdin(if stdin.is_empty() {
                Stdio::null()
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
