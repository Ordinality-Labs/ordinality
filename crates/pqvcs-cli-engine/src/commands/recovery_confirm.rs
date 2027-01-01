//! Shared tree-transition preview and `[y/N/d/s]` confirmation guard for
//! state-jumping recovery commands (`ord undo --op`, `ord op restore`, and
//! `ord agent rollback`).

use std::io::{self, BufRead, Write};
use std::path::PathBuf;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::ObjectStore;

use crate::commands::diff_core::PatchRenderMode;
use crate::commands::dry_run::{render_dry_run_preview, render_tree_diff_preview};
use crate::commands::undo_helpers::{write_branch_deltas, BranchDelta};
use crate::commands::RunContext;
use crate::error::CliError;

/// Inputs describing a tree-level recovery transition to preview and confirm
/// before mutating the working copy or operation log.
pub struct TreeTransitionConfirm<'a> {
    /// Object store backing both `from` and `to` trees.
    pub store: &'a dyn ObjectStore,
    /// One-line human preview header (for example, `"would undo abcd1234 (save)"`).
    pub header: &'a str,
    /// Current working-copy tree ID.
    pub from: &'a ObjectId,
    /// Target working-copy tree ID.
    pub to: &'a ObjectId,
    /// Branch pointer deltas between the current and target views.
    pub branches: &'a [BranchDelta],
    /// Whether to include the `branches:` section even when `branches` is empty.
    pub show_branch_deltas: bool,
    /// Whether `--stat` was requested on the command line.
    pub show_stat: bool,
    /// Whether `-p`/`--patch` was requested on the command line.
    pub show_patch: bool,
    /// Whether `-y`/`--yes` was passed to bypass interactive confirmation.
    pub yes: bool,
    /// Prompt text rendered before `[y/N/d/s] `.
    pub prompt: &'a str,
    /// Message printed when the user declines or hits EOF.
    pub decline_message: &'a str,
}

impl std::fmt::Debug for TreeTransitionConfirm<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TreeTransitionConfirm")
            .field("header", &self.header)
            .field("from", &self.from)
            .field("to", &self.to)
            .field("branches_len", &self.branches.len())
            .field("show_branch_deltas", &self.show_branch_deltas)
            .field("show_stat", &self.show_stat)
            .field("show_patch", &self.show_patch)
            .field("yes", &self.yes)
            .field("prompt", &self.prompt)
            .field("decline_message", &self.decline_message)
            .finish()
    }
}

/// Enforces the shared confirmation guard for a tree-transition recovery
/// command using standard input and `ctx`'s stdout writer.
///
/// Returns `Ok(true)` immediately when `req.yes` is set, returns
/// [`CliError::NeedsYes`] when `--json` or non-interactive mode is active
/// without `--yes`, and otherwise prints the tree preview and prompts
/// `[y/N/d/s]` on an interactive terminal.
pub fn confirm_tree_transition(
    ctx: &RunContext,
    req: &TreeTransitionConfirm<'_>,
) -> Result<bool, CliError> {
    if req.yes {
        return Ok(true);
    }
    let is_terminal = ctx.stdin_is_interactive() && ctx.stdout_is_terminal();
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let mut output = ctx.stdout_writer();
    confirm_tree_transition_with_terminal(ctx, req, is_terminal, &mut input, &mut output)
}

/// Same as [`confirm_tree_transition`], with explicit terminal state and I/O
/// streams for deterministic unit and CLI integration testing.
pub fn confirm_tree_transition_with_terminal(
    ctx: &RunContext,
    req: &TreeTransitionConfirm<'_>,
    is_terminal: bool,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
) -> Result<bool, CliError> {
    if req.yes {
        return Ok(true);
    }
    ctx.require_interactive_confirmation(req.yes, is_terminal)?;

    let style = ctx.presentation().style();
    let mut preview = render_dry_run_preview(req.store, req.header, req.from, req.to, style)?;
    if req.show_branch_deltas || !req.branches.is_empty() {
        write_branch_deltas(&mut preview, req.branches, style);
    }
    if req.show_stat || req.show_patch {
        preview.push_str(&render_tree_diff_preview(
            req.store,
            req.from,
            req.to,
            req.show_stat,
            req.show_patch,
            style,
            PatchRenderMode::from_context(ctx),
        )?);
    }
    write_stdout_bytes(output, preview.as_bytes())?;

    let mut cached_stat: Option<String> = None;
    let mut cached_patch: Option<String> = None;
    let mut answer = String::new();
    let prompt_line = format!("{} [y/N/d/s] ", req.prompt);
    let decline_line = format!("{}\n", req.decline_message);
    let empty_diff_line = format!("{}\n", style.dim("no working-copy path changes"));

    loop {
        write_stdout_bytes(output, prompt_line.as_bytes())?;
        answer.clear();
        let bytes_read = input
            .read_line(&mut answer)
            .map_err(|source| CliError::Io {
                path: PathBuf::from("<standard input>"),
                source,
            })?;
        if bytes_read == 0 {
            write_stdout_bytes(output, decline_line.as_bytes())?;
            return Ok(false);
        }
        match answer.trim().to_ascii_lowercase().as_str() {
            "y" | "yes" => return Ok(true),
            "s" | "stat" => {
                let text = match cached_stat {
                    Some(ref cached) => cached.as_str(),
                    None => {
                        let rendered = render_tree_diff_preview(
                            req.store,
                            req.from,
                            req.to,
                            true,
                            false,
                            style,
                            PatchRenderMode::TerminalSanitized,
                        )?;
                        cached_stat.insert(if rendered.is_empty() {
                            empty_diff_line.clone()
                        } else {
                            rendered
                        })
                    }
                };
                write_stdout_bytes(output, text.as_bytes())?;
            }
            "d" | "diff" => {
                let text = match cached_patch {
                    Some(ref cached) => cached.as_str(),
                    None => {
                        let rendered = render_tree_diff_preview(
                            req.store,
                            req.from,
                            req.to,
                            false,
                            true,
                            style,
                            PatchRenderMode::TerminalSanitized,
                        )?;
                        cached_patch.insert(if rendered.is_empty() {
                            empty_diff_line.clone()
                        } else {
                            rendered
                        })
                    }
                };
                write_stdout_bytes(output, text.as_bytes())?;
            }
            _ => {
                write_stdout_bytes(output, decline_line.as_bytes())?;
                return Ok(false);
            }
        }
    }
}

fn write_stdout_bytes(output: &mut dyn Write, bytes: &[u8]) -> Result<(), CliError> {
    output
        .write_all(bytes)
        .and_then(|()| output.flush())
        .map_err(|source| CliError::Io {
            path: PathBuf::from("<standard output>"),
            source,
        })
}

#[cfg(test)]
#[path = "recovery_confirm_tests.rs"]
mod tests;
