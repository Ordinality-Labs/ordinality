//! Command palette dispatch, custom TOML commands, `$EDITOR` / `:` terminal handoff,
//! and visual DAG target selection in `Tab::Log`.

use std::path::PathBuf;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::app::{App, Tab};
use crate::command_palette::{CommandPaletteModal, PaletteEntry, PaletteTarget};
use crate::custom_commands::{
    expand_argv, split_command_template, CommandContext, CommandOutputMode,
};
use crate::keymap::{Action, KeyBinding};
use crate::modal::{ActiveModal, OutputModal, PromptAction, TextPromptModal};
use crate::model::short_id;

/// External command queued by [`App`] for execution by the terminal event loop in `main.rs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingExternalCommand {
    pub label: String,
    pub program: String,
    pub args: Vec<String>,
    pub output_mode: CommandOutputMode,
}

/// Result of running a [`PendingExternalCommand`] returned to [`App::finish_external_command`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalCommandOutcome {
    pub label: String,
    pub status_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub spawn_error: Option<String>,
    pub output_mode: CommandOutputMode,
}

/// Operation being targeted during visual DAG target selection on `Tab::Log`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogTargetOp {
    Squash,
    Rebase,
    Compare,
}

impl LogTargetOp {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Squash => "Squash",
            Self::Rebase => "Rebase",
            Self::Compare => "Compare",
        }
    }

    pub(crate) const fn confirm_verb(self) -> &'static str {
        match self {
            Self::Squash | Self::Rebase => "preview",
            Self::Compare => "diff",
        }
    }
}

/// Active visual DAG target selection state on `Tab::Log`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogTargetSelection {
    pub op: LogTargetOp,
    pub source_revision: String,
    pub source_change_id: String,
    /// Filtered list index of the source revision.
    pub source_index: usize,
    /// Filtered list index of the currently highlighted destination node.
    pub target_index: usize,
}

impl App {
    /// Takes any pending external command queued for terminal suspend/resume execution.
    pub fn take_pending_external_command(&mut self) -> Option<PendingExternalCommand> {
        self.pending_external_command.take()
    }

    /// Records the outcome of an external command and refreshes repository state.
    pub fn finish_external_command(&mut self, outcome: ExternalCommandOutcome) {
        self.invalidate_and_refresh_active();

        if let Some(err) = outcome.spawn_error {
            let msg = format!("failed to run `{}`: {err}", outcome.label);
            self.record_error(self.active_tab, msg.clone(), None);
            self.banner = Some(crate::app::Banner {
                is_error: true,
                message: msg,
                hint: None,
            });
            return;
        }

        let code = outcome.status_code.unwrap_or(-1);
        match outcome.output_mode {
            CommandOutputMode::Terminal => {
                if code == 0 {
                    self.set_info(format!("finished `{}` (exit 0); refreshed", outcome.label));
                } else {
                    let msg = format!("`{}` exited with status {code}", outcome.label);
                    self.record_error(self.active_tab, msg.clone(), None);
                    self.banner = Some(crate::app::Banner {
                        is_error: true,
                        message: msg,
                        hint: None,
                    });
                }
            }
            CommandOutputMode::Banner => {
                let first_line = outcome
                    .stdout
                    .lines()
                    .chain(outcome.stderr.lines())
                    .map(str::trim)
                    .find(|l| !l.is_empty());
                if code == 0 {
                    let summary = match first_line {
                        Some(line) => format!("{}: {line}", outcome.label),
                        None => format!("finished `{}` (exit 0)", outcome.label),
                    };
                    self.set_info(summary);
                } else {
                    let detail = first_line.unwrap_or("command failed");
                    let msg = format!("`{}` exited {code}: {detail}", outcome.label);
                    self.record_error(self.active_tab, msg.clone(), None);
                    self.banner = Some(crate::app::Banner {
                        is_error: true,
                        message: msg,
                        hint: None,
                    });
                }
            }
            CommandOutputMode::Modal => {
                let mut lines: Vec<String> = Vec::new();
                if !outcome.stdout.is_empty() {
                    lines.extend(outcome.stdout.lines().map(ToOwned::to_owned));
                }
                if !outcome.stderr.is_empty() {
                    if !lines.is_empty() {
                        lines.push(String::new());
                    }
                    lines.push("--- stderr ---".to_owned());
                    lines.extend(outcome.stderr.lines().map(ToOwned::to_owned));
                }
                if lines.is_empty() {
                    lines.push("(no output)".to_owned());
                }
                self.modal = Some(ActiveModal::Output(OutputModal {
                    title: format!(" {} ", outcome.label),
                    header: format!("Exit status: {code}"),
                    lines,
                    scroll: 0,
                }));
            }
        }
    }

    /// Opens the searchable `ActiveModal::CommandPalette` overlay ranked for the active tab.
    pub fn open_command_palette(&mut self) {
        let palette =
            CommandPaletteModal::new(&self.keymap, &self.custom_commands, self.active_tab);
        self.mouse.picker_scroll_offset.set(0);
        self.mouse.last_picker_click = None;
        self.modal = Some(ActiveModal::CommandPalette(palette));
    }

    /// Handles keyboard input while `ActiveModal::CommandPalette` is open.
    pub(crate) fn handle_command_palette_key(
        &mut self,
        mut palette: CommandPaletteModal,
        key: KeyEvent,
    ) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        match key.code {
            KeyCode::Esc => {
                if !palette.query.is_empty() {
                    palette.clear_query();
                    self.mouse.picker_scroll_offset.set(0);
                    self.mouse.last_picker_click = None;
                    self.modal = Some(ActiveModal::CommandPalette(palette));
                } else {
                    self.mouse.picker_scroll_offset.set(0);
                    self.mouse.last_picker_click = None;
                    self.set_info("command palette closed");
                }
            }
            KeyCode::Enter => {
                self.mouse.picker_scroll_offset.set(0);
                self.mouse.last_picker_click = None;
                if let Some(entry) = palette.selected_entry().cloned() {
                    self.execute_palette_entry(entry);
                } else {
                    self.set_info("no matching command");
                }
            }
            KeyCode::Down => {
                palette.move_down();
                self.modal = Some(ActiveModal::CommandPalette(palette));
            }
            KeyCode::Up => {
                palette.move_up();
                self.modal = Some(ActiveModal::CommandPalette(palette));
            }
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Char('j') | KeyCode::Char('J')
                if ctrl =>
            {
                palette.move_down();
                self.modal = Some(ActiveModal::CommandPalette(palette));
            }
            KeyCode::Char('p') | KeyCode::Char('P') | KeyCode::Char('k') | KeyCode::Char('K')
                if ctrl =>
            {
                palette.move_up();
                self.modal = Some(ActiveModal::CommandPalette(palette));
            }
            KeyCode::PageDown => {
                palette.page_down(8);
                self.modal = Some(ActiveModal::CommandPalette(palette));
            }
            KeyCode::PageUp => {
                palette.page_up(8);
                self.modal = Some(ActiveModal::CommandPalette(palette));
            }
            KeyCode::Left => {
                palette.move_left();
                self.modal = Some(ActiveModal::CommandPalette(palette));
            }
            KeyCode::Right => {
                palette.move_right();
                self.modal = Some(ActiveModal::CommandPalette(palette));
            }
            KeyCode::Backspace => {
                palette.backspace();
                self.mouse.picker_scroll_offset.set(0);
                self.mouse.last_picker_click = None;
                self.modal = Some(ActiveModal::CommandPalette(palette));
            }
            KeyCode::Char('w') | KeyCode::Char('W') if ctrl => {
                palette.delete_word_backward();
                self.mouse.picker_scroll_offset.set(0);
                self.mouse.last_picker_click = None;
                self.modal = Some(ActiveModal::CommandPalette(palette));
            }
            KeyCode::Char('u') | KeyCode::Char('U') if ctrl => {
                palette.clear_query();
                self.mouse.picker_scroll_offset.set(0);
                self.mouse.last_picker_click = None;
                self.modal = Some(ActiveModal::CommandPalette(palette));
            }
            KeyCode::Char(c) if !ctrl && !alt => {
                palette.insert_char(c);
                self.mouse.picker_scroll_offset.set(0);
                self.mouse.last_picker_click = None;
                self.modal = Some(ActiveModal::CommandPalette(palette));
            }
            _ => {
                self.modal = Some(ActiveModal::CommandPalette(palette));
            }
        }
    }

    /// Executes a chosen [`PaletteEntry`] from the command palette.
    pub(crate) fn execute_palette_entry(&mut self, entry: PaletteEntry) {
        match entry.target {
            PaletteTarget::Builtin(action) => {
                self.execute_builtin_palette_action(action);
            }
            PaletteTarget::Custom(id) => {
                self.trigger_custom_command(&id);
            }
        }
    }

    pub(crate) fn execute_builtin_palette_action(&mut self, action: Action) {
        if action.tab_priority(self.active_tab).is_some() {
            self.dispatch_action(action);
            return;
        }
        if let Some(target_tab) = action.primary_tab() {
            if self.active_tab != target_tab {
                self.select_tab(target_tab);
            }
            self.dispatch_action(action);
            return;
        }
        self.set_info(format!(
            "`{}` is only active on: {}",
            action.label(),
            action.scope_label()
        ));
    }

    /// Checks whether a normal-mode key matches a user-defined `[commands.<id>]` keybinding.
    pub(crate) fn try_dispatch_custom_command_key(&mut self, key: KeyEvent) -> bool {
        let needle = KeyBinding::from_event(key);
        if needle.is_emergency_exit() {
            return false;
        }
        let matching_id = self
            .custom_commands
            .iter()
            .find(|cmd| cmd.applies_to_tab(self.active_tab) && cmd.key == Some(needle))
            .map(|cmd| cmd.id.clone());
        if let Some(id) = matching_id {
            self.trigger_custom_command(&id);
            return true;
        }
        false
    }

    /// Triggers a configured custom command by ID, opening its optional prompt first if configured.
    pub fn trigger_custom_command(&mut self, id: &str) {
        let Some(cmd) = self.custom_commands.iter().find(|c| c.id == id).cloned() else {
            self.set_info(format!("unknown custom command `{id}`"));
            return;
        };
        if !cmd.applies_to_tab(self.active_tab)
            && let Some(&first_tab) = cmd.tabs.first()
        {
            self.select_tab(first_tab);
        }
        if let Some(prompt_text) = cmd.prompt.clone() {
            self.modal = Some(ActiveModal::TextPrompt(TextPromptModal::new(
                format!(" {} ", cmd.title),
                prompt_text,
                String::new(),
                "Enter: Run command | Esc: Cancel",
                PromptAction::CustomCommandPrompt {
                    command_id: cmd.id.clone(),
                },
                false,
            )));
            return;
        }
        self.queue_custom_command(&cmd, None);
    }

    pub(crate) fn submit_custom_command_prompt(&mut self, command_id: &str, input: String) {
        let Some(cmd) = self
            .custom_commands
            .iter()
            .find(|c| c.id == command_id)
            .cloned()
        else {
            self.set_info(format!("unknown custom command `{command_id}`"));
            return;
        };
        self.queue_custom_command(&cmd, Some(input));
    }

    fn queue_custom_command(
        &mut self,
        cmd: &crate::custom_commands::CustomCommand,
        prompt_input: Option<String>,
    ) {
        let ctx = self.build_command_context(prompt_input);
        match expand_argv(&cmd.argv, &ctx) {
            Ok((program, args)) => {
                self.pending_external_command = Some(PendingExternalCommand {
                    label: cmd.title.clone(),
                    program,
                    args,
                    output_mode: cmd.output,
                });
            }
            Err(err) => {
                self.set_info(format!("cannot run `{}`: {err}", cmd.title));
            }
        }
    }

    /// Opens the `:` ad-hoc command prompt modal.
    pub fn open_adhoc_command_prompt(&mut self) {
        self.modal = Some(ActiveModal::TextPrompt(TextPromptModal::new(
            " Run Command (:) ",
            "Command to run in terminal (supports {{revision}}, {{file}}, {{agent_run}}, {{workspace}}):",
            String::new(),
            "Enter: Run in terminal | Esc: Cancel",
            PromptAction::AdHocCommand,
            false,
        )));
    }

    pub(crate) fn submit_adhoc_command(&mut self, raw: &str) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            self.set_info("command canceled (empty input)");
            return;
        }
        let tokens = match split_command_template(trimmed) {
            Ok(t) if !t.is_empty() => t,
            Ok(_) => {
                self.set_info("command canceled (empty input)");
                return;
            }
            Err(err) => {
                self.set_info(format!("invalid command syntax: {err}"));
                return;
            }
        };
        let ctx = self.build_command_context(None);
        match expand_argv(&tokens, &ctx) {
            Ok((program, args)) => {
                self.pending_external_command = Some(PendingExternalCommand {
                    label: trimmed.to_owned(),
                    program,
                    args,
                    output_mode: CommandOutputMode::Terminal,
                });
            }
            Err(err) => {
                self.set_info(format!("cannot run command: {err}"));
            }
        }
    }

    /// Queues `$VISUAL` / `$EDITOR` for the selected file in `Tab::Status`, `Tab::Diff`, or `Tab::Conflicts`.
    pub fn open_editor_for_selected_file(&mut self) {
        let rel_path = match self.active_tab {
            Tab::Status => self.selected_status_change().map(|c| c.path.clone()),
            Tab::Diff => self.selected_diff_file().map(|f| f.path.clone()),
            Tab::Conflicts => self.selected_conflict().map(|c| c.path.clone()),
            Tab::Blame => self.selected_blame_file().map(ToOwned::to_owned),
            _ => None,
        };
        let Some(rel_path) = rel_path else {
            self.set_info("no file selected to open in $EDITOR");
            return;
        };

        let full_path = self.client.repo_dir().join(&rel_path);
        let (program, mut args) = resolve_editor_command();
        args.push(full_path.to_string_lossy().into_owned());
        self.pending_external_command = Some(PendingExternalCommand {
            label: format!("{program} {rel_path}"),
            program,
            args,
            output_mode: CommandOutputMode::Terminal,
        });
    }

    /// Builds the current [`CommandContext`] from active tab selections.
    pub fn build_command_context(&self, prompt: Option<String>) -> CommandContext {
        let (revision, change_id) = match self.active_tab {
            Tab::Log => self
                .selected_log_revision()
                .map(|r| (Some(r.revision.clone()), Some(r.change_id.clone())))
                .unwrap_or((None, None)),
            Tab::Evolog => self
                .selected_evolog_entry()
                .map(|e| (Some(e.revision.clone()), Some(e.change_id.clone())))
                .unwrap_or((None, None)),
            Tab::Diff => (
                self.diff_target
                    .revision()
                    .map(str::to_owned)
                    .or_else(|| Some("@".to_owned())),
                None,
            ),
            _ => {
                if !self.status.working_copy.is_empty() {
                    (Some("@".to_owned()), Some(self.status.working_copy.clone()))
                } else {
                    self.selected_log_revision()
                        .map(|r| (Some(r.revision.clone()), Some(r.change_id.clone())))
                        .unwrap_or((None, None))
                }
            }
        };

        let file = match self.active_tab {
            Tab::Status => self.selected_status_change().map(|c| c.path.clone()),
            Tab::Diff => self.selected_diff_file().map(|f| f.path.clone()),
            Tab::Conflicts => self.selected_conflict().map(|c| c.path.clone()),
            Tab::Blame => self.selected_blame_file().map(ToOwned::to_owned),
            _ => self
                .selected_status_change()
                .map(|c| c.path.clone())
                .or_else(|| self.selected_diff_file().map(|f| f.path.clone())),
        };

        let agent_run = self.selected_agent_run().map(|a| a.run_id.clone());
        let workspace = self.selected_workspace().map(|w| w.name.clone());

        CommandContext {
            revision,
            change_id,
            file,
            agent_run,
            workspace,
            prompt,
            repo: self.client.repo_dir().to_string_lossy().into_owned(),
        }
    }

    /// Starts visual DAG target selection on `Tab::Log` for squash or rebase.
    pub fn start_log_target_selection(&mut self, op: LogTargetOp) {
        let filtered = self.filtered_log_indices();
        let Some(&rev_idx) = filtered.get(self.log_selected) else {
            self.set_info(format!(
                "no revision selected to {}",
                op.label().to_ascii_lowercase()
            ));
            return;
        };
        let rev = &self.log.revisions[rev_idx];
        let source_index = self.log_selected;
        let target_index = if source_index + 1 < filtered.len() {
            source_index + 1
        } else {
            source_index.saturating_sub(1)
        };
        let short = short_id(&rev.revision, 8).to_owned();
        self.log_target_select = Some(LogTargetSelection {
            op,
            source_revision: rev.revision.clone(),
            source_change_id: rev.change_id.clone(),
            source_index,
            target_index,
        });
        self.set_info(format!(
            "{} {short}: move target with j/k, Enter to {}, m for manual revset, Esc to cancel",
            op.label(),
            op.confirm_verb()
        ));
    }

    /// Handles keyboard input while visual DAG target selection is active on `Tab::Log`.
    pub(crate) fn handle_log_target_select_key(&mut self, key: KeyEvent) {
        let Some(mut sel) = self.log_target_select.take() else {
            return;
        };
        let filtered = self.filtered_log_indices();
        if filtered.is_empty() {
            self.set_info("target selection canceled (no visible revisions)");
            return;
        }
        let max_idx = filtered.len() - 1;
        sel.target_index = sel.target_index.min(max_idx);

        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => {
                self.log_selected = sel.source_index.min(max_idx);
                self.set_info("canceled (no repository changes made)");
            }
            KeyCode::Down | KeyCode::Char('j') => {
                if sel.target_index < max_idx {
                    sel.target_index += 1;
                }
                self.log_selected = sel.target_index;
                self.log_target_select = Some(sel);
            }
            KeyCode::Up | KeyCode::Char('k') => {
                sel.target_index = sel.target_index.saturating_sub(1);
                self.log_selected = sel.target_index;
                self.log_target_select = Some(sel);
            }
            KeyCode::Char('g') => {
                sel.target_index = 0;
                self.log_selected = 0;
                self.log_target_select = Some(sel);
            }
            KeyCode::Char('G') => {
                sel.target_index = max_idx;
                self.log_selected = max_idx;
                self.log_target_select = Some(sel);
            }
            KeyCode::Char('m') | KeyCode::Char('/') => {
                // Restore source selection and open manual revset fallback prompt.
                self.log_selected = sel.source_index.min(max_idx);
                match sel.op {
                    LogTargetOp::Squash => self.open_squash_prompt(),
                    LogTargetOp::Rebase => self.open_rebase_prompt(),
                    LogTargetOp::Compare => self.open_compare_prompt(),
                }
            }
            KeyCode::Enter => {
                let target_rev = self.log.revisions[filtered[sel.target_index]]
                    .revision
                    .clone();
                if target_rev == sel.source_revision {
                    self.set_info("destination revision cannot be the same as source revision");
                    self.log_target_select = Some(sel);
                    return;
                }
                match sel.op {
                    LogTargetOp::Squash => {
                        self.preview_squash(sel.source_revision, target_rev, Vec::new(), None);
                    }
                    LogTargetOp::Rebase => {
                        self.preview_rebase(sel.source_revision, target_rev);
                    }
                    LogTargetOp::Compare => {
                        self.log_selected = sel.source_index.min(max_idx);
                        self.open_diff_for_log_range(sel.source_revision, target_rev);
                    }
                }
            }
            _ => {
                self.log_target_select = Some(sel);
            }
        }
    }

    /// Handles keyboard input while `ActiveModal::Output` is open.
    pub(crate) fn handle_output_modal_key(&mut self, mut output: OutputModal, key: KeyEvent) {
        let max_scroll = self.confirm_max_scroll.get();
        if self.keymap.matches_action(key, Action::CancelOrClear)
            || self.keymap.matches_action(key, Action::Quit)
            || self.keymap.matches_action(key, Action::Activate)
        {
            self.confirm_max_scroll.set(None);
        } else if self.keymap.matches_action(key, Action::MoveDown) {
            output.scroll_down(1, max_scroll);
            self.modal = Some(ActiveModal::Output(output));
        } else if self.keymap.matches_action(key, Action::MoveUp) {
            output.scroll_up(1, max_scroll);
            self.modal = Some(ActiveModal::Output(output));
        } else if self.keymap.matches_action(key, Action::PageDown) {
            output.scroll_down(10, max_scroll);
            self.modal = Some(ActiveModal::Output(output));
        } else if self.keymap.matches_action(key, Action::PageUp) {
            output.scroll_up(10, max_scroll);
            self.modal = Some(ActiveModal::Output(output));
        } else if self.keymap.matches_action(key, Action::HalfPageDown) {
            output.scroll_down(5, max_scroll);
            self.modal = Some(ActiveModal::Output(output));
        } else if self.keymap.matches_action(key, Action::HalfPageUp) {
            output.scroll_up(5, max_scroll);
            self.modal = Some(ActiveModal::Output(output));
        } else if self.keymap.matches_action(key, Action::JumpTop) {
            output.jump_top();
            self.modal = Some(ActiveModal::Output(output));
        } else if self.keymap.matches_action(key, Action::JumpBottom) {
            output.jump_bottom(max_scroll);
            self.modal = Some(ActiveModal::Output(output));
        } else {
            match key.code {
                KeyCode::Esc | KeyCode::Enter => {
                    self.confirm_max_scroll.set(None);
                }
                KeyCode::Down => {
                    output.scroll_down(1, max_scroll);
                    self.modal = Some(ActiveModal::Output(output));
                }
                KeyCode::Up => {
                    output.scroll_up(1, max_scroll);
                    self.modal = Some(ActiveModal::Output(output));
                }
                KeyCode::PageDown => {
                    output.scroll_down(10, max_scroll);
                    self.modal = Some(ActiveModal::Output(output));
                }
                KeyCode::PageUp => {
                    output.scroll_up(10, max_scroll);
                    self.modal = Some(ActiveModal::Output(output));
                }
                _ => {
                    self.modal = Some(ActiveModal::Output(output));
                }
            }
        }
    }
}

/// Resolves the external editor executable and base arguments from `$VISUAL` / `$EDITOR`.
pub fn resolve_editor_command() -> (String, Vec<String>) {
    for var in ["VISUAL", "EDITOR"] {
        if let Ok(raw) = std::env::var(var)
            && !raw.trim().is_empty()
            && let Ok(mut tokens) = split_command_template(&raw)
            && !tokens.is_empty()
        {
            let prog = tokens.remove(0);
            return (prog, tokens);
        }
    }
    #[cfg(windows)]
    {
        ("notepad".to_owned(), Vec::new())
    }
    #[cfg(not(windows))]
    {
        ("vi".to_owned(), Vec::new())
    }
}

/// Executes a [`PendingExternalCommand`] in `repo_dir` using either foreground inherited stdio
/// (`Terminal`) or captured stdout/stderr (`Banner` / `Modal`).
pub fn execute_external_command(
    cmd: &PendingExternalCommand,
    repo_dir: &PathBuf,
) -> ExternalCommandOutcome {
    let mut proc = std::process::Command::new(&cmd.program);
    proc.args(&cmd.args).current_dir(repo_dir);

    match cmd.output_mode {
        CommandOutputMode::Terminal => match proc.status() {
            Ok(status) => ExternalCommandOutcome {
                label: cmd.label.clone(),
                status_code: status.code(),
                stdout: String::new(),
                stderr: String::new(),
                spawn_error: None,
                output_mode: cmd.output_mode,
            },
            Err(err) => ExternalCommandOutcome {
                label: cmd.label.clone(),
                status_code: None,
                stdout: String::new(),
                stderr: String::new(),
                spawn_error: Some(err.to_string()),
                output_mode: cmd.output_mode,
            },
        },
        CommandOutputMode::Banner | CommandOutputMode::Modal => match proc.output() {
            Ok(output) => ExternalCommandOutcome {
                label: cmd.label.clone(),
                status_code: output.status.code(),
                stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
                spawn_error: None,
                output_mode: cmd.output_mode,
            },
            Err(err) => ExternalCommandOutcome {
                label: cmd.label.clone(),
                status_code: None,
                stdout: String::new(),
                stderr: String::new(),
                spawn_error: Some(err.to_string()),
                output_mode: cmd.output_mode,
            },
        },
    }
}
