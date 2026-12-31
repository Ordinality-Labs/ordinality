//! Centralized non-interactive prompting, patch, and editor guards on [`RunContext`].

use std::io::{self, IsTerminal, Write};
use std::path::PathBuf;

use pqvcs_cli_core::error::CliError;

use super::{RunContext, NON_INTERACTIVE_VAR};

impl RunContext {
    /// Returns whether interactive prompts and editor launches are explicitly
    /// disabled by `--non-interactive`, a non-empty `ORD_NON_INTERACTIVE`
    /// environment variable, or an active agent run ([`Self::in_agent_run`]).
    pub fn is_non_interactive_enforced(&self) -> bool {
        self.non_interactive
            || self.in_agent_run()
            || pqvcs_cli_core::env::var_os(NON_INTERACTIVE_VAR)
                .is_some_and(|value| !value.is_empty())
    }

    /// Returns whether interactive prompting and editor launches are permitted
    /// for this run context.
    ///
    /// Returns `false` when `stdin_is_terminal` is `false`, `--non-interactive`
    /// is set, `ORD_NON_INTERACTIVE` is set to a non-empty value, or an agent
    /// run is active ([`Self::in_agent_run`]).
    pub fn is_interactive(&self, stdin_is_terminal: bool) -> bool {
        stdin_is_terminal && !self.is_non_interactive_enforced()
    }

    /// Enforces that interactive hunk/patch selection (`-p`/`--patch`) is
    /// permitted for this run context.
    ///
    /// Returns [`CliError::InteractiveRequired`] with a command-specific
    /// recovery hint whenever [`Self::is_interactive`] is `false`.
    pub fn require_interactive_patch(
        &self,
        command: &str,
        stdin_is_terminal: bool,
        hint: &str,
    ) -> Result<(), CliError> {
        if !self.is_interactive(stdin_is_terminal) {
            return Err(CliError::interactive_required(
                format!("{command} -p/--patch requires an interactive terminal"),
                hint,
            ));
        }
        Ok(())
    }

    /// Enforces that an interactive `[y/N]` confirmation prompt can be shown.
    ///
    /// Returns `Ok(())` when `yes` is already set. Otherwise returns
    /// [`CliError::NeedsYes`] when `--json` is active or when
    /// [`Self::is_interactive`] is `false` for `is_terminal`.
    pub fn require_interactive_confirmation(
        &self,
        yes: bool,
        is_terminal: bool,
    ) -> Result<(), CliError> {
        if yes {
            return Ok(());
        }
        if self.is_json() || !self.is_interactive(is_terminal) {
            return Err(CliError::NeedsYes);
        }
        Ok(())
    }

    /// Returns whether an inline operator approval prompt is permitted for this
    /// run context, even when invoked inside an active agent run.
    ///
    /// Returns `false` when `stdin_is_terminal` is `false`, `--non-interactive`
    /// is set, `--json` output is active, or `ORD_NON_INTERACTIVE` is set to a
    /// non-empty value.
    pub fn can_prompt_operator(&self, stdin_is_terminal: bool) -> bool {
        stdin_is_terminal
            && !self.non_interactive
            && !self.is_json()
            && !pqvcs_cli_core::env::var_os(NON_INTERACTIVE_VAR)
                .is_some_and(|value| !value.is_empty())
    }

    /// Returns whether interactive prompting and editor launches are permitted
    /// for this run context using the process's standard input terminal state.
    pub fn stdin_is_interactive(&self) -> bool {
        self.is_interactive(io::stdin().is_terminal())
    }

    /// Prompts for `[y/N]` confirmation on standard output / standard input.
    ///
    /// Returns `Ok(true)` immediately when `yes` is `true`, and
    /// `Err(CliError::NeedsYes)` when `--json` is active or interactive mode is
    /// disallowed for the current terminal state.
    pub fn confirm_prompt(&self, yes: bool, prompt: &str) -> Result<bool, CliError> {
        if yes {
            return Ok(true);
        }
        let stdin = io::stdin();
        let is_terminal = stdin.is_terminal() && self.stdout_is_terminal();
        let mut input = stdin.lock();
        let mut output = self.stdout_writer();
        self.confirm_prompt_in(yes, is_terminal, prompt, &mut input, &mut output)
    }

    /// Prompts for `[y/N]` confirmation using explicit terminal state and I/O
    /// streams, gating on `!self.is_json() && self.is_interactive(is_terminal)`.
    pub fn confirm_prompt_in(
        &self,
        yes: bool,
        is_terminal: bool,
        prompt: &str,
        input: &mut dyn io::BufRead,
        output: &mut dyn Write,
    ) -> Result<bool, CliError> {
        if yes {
            return Ok(true);
        }
        if self.is_json() || !self.is_interactive(is_terminal) {
            return Err(CliError::NeedsYes);
        }
        output
            .write_all(prompt.as_bytes())
            .and_then(|()| output.flush())
            .map_err(|source| CliError::Io {
                path: PathBuf::from("<standard output>"),
                source,
            })?;
        let mut answer = String::new();
        input
            .read_line(&mut answer)
            .map_err(|source| CliError::Io {
                path: PathBuf::from("<standard input>"),
                source,
            })?;
        Ok(matches!(
            answer.trim().to_ascii_lowercase().as_str(),
            "y" | "yes"
        ))
    }

    /// Requires interactive mode for a patch or interactive prompt workflow,
    /// returning [`CliError::Editor`] when `is_terminal` is `false` or any
    /// non-interactive guard is active.
    pub fn require_interactive(&self, is_terminal: bool, action: &str) -> Result<(), CliError> {
        if !self.is_interactive(is_terminal) {
            return Err(CliError::Editor(format!(
                "{action} requires an interactive terminal"
            )));
        }
        Ok(())
    }

    /// Requires interactive mode for an editor-driven workflow (such as
    /// `ord rebase -i`), blocking launches whenever `--json`,
    /// `--non-interactive`, `ORD_NON_INTERACTIVE`, or an active agent run is
    /// set even if an explicit editor (`$VISUAL`, `$EDITOR`, or `core.editor`)
    /// is configured.
    pub fn require_interactive_editor(
        &self,
        is_terminal: bool,
        has_explicit_editor: bool,
        action: &str,
    ) -> Result<(), CliError> {
        if self.is_json() {
            return Err(CliError::Editor(format!(
                "{action} cannot launch an editor with --json"
            )));
        }
        if !self.is_interactive(true) {
            return Err(CliError::Editor(format!(
                "{action} cannot launch an editor in non-interactive mode"
            )));
        }
        if !self.is_interactive(is_terminal || has_explicit_editor) {
            return Err(CliError::Editor(format!(
                "{action} requires an interactive terminal or an explicitly configured editor ($VISUAL, $EDITOR, or core.editor)"
            )));
        }
        Ok(())
    }

    /// Requires interactive mode or an explicitly configured scripted editor
    /// for editor-driven JSON automation workflows (such as `ord rebase -i --json`).
    ///
    /// Always blocks launches whenever `--non-interactive`,
    /// `ORD_NON_INTERACTIVE`, or an active agent run is set, even if an
    /// explicit editor is configured. When `--json` is active, requires an
    /// explicitly configured editor (`$VISUAL`, `$EDITOR`, or `core.editor`)
    /// so JSON pipelines never spawn a fallback interactive editor on a TTY.
    pub fn require_scripted_or_interactive_editor(
        &self,
        is_terminal: bool,
        has_explicit_editor: bool,
        action: &str,
    ) -> Result<(), CliError> {
        if !self.is_interactive(true) {
            return Err(CliError::Editor(format!(
                "{action} cannot launch an editor in non-interactive mode"
            )));
        }
        if self.is_json() && !has_explicit_editor {
            return Err(CliError::Editor(format!(
                "{action} with --json requires an explicitly configured editor ($VISUAL, $EDITOR, or core.editor)"
            )));
        }
        if !self.is_interactive(is_terminal || has_explicit_editor) {
            return Err(CliError::Editor(format!(
                "{action} requires an interactive terminal or an explicitly configured editor ($VISUAL, $EDITOR, or core.editor)"
            )));
        }
        Ok(())
    }
}
