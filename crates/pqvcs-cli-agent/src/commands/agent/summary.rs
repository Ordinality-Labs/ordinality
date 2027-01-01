//! Exit summary, `--json` envelope, and `--run-id-file` output for direct `ord agent` runs.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::hash::ObjectId;

use super::close::end_unlaunched_run;
use super::isolated::cleanup_isolated_workspace_on_launch_error;
use super::list::style_run_status;
use super::metadata::{format_run_status_label, write_metadata_json};
use super::{resolve_run, run_end, summarize_run};
use crate::commands::{log, open_index_read_only, RunContext};
use crate::display::{escape, escape_cow};
use crate::error::CliError;
use crate::json::{self, JsonObject, JsonSink};
use crate::keys::Signer;
use crate::ops::OpIndex;
use crate::repo::Repo;

#[cfg(test)]
mod tests;

/// Metadata summary for one recorded agent run.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct RunSummary {
    pub(super) run_id: String,
    pub(super) workload: Option<Vec<u8>>,
    pub(super) status: super::RunStatus,
    pub(super) started_at: u64,
    pub(super) ended_at: Option<u64>,
    pub(super) duration_secs: Option<u64>,
    pub(super) start_op: ObjectId,
    pub(super) end_op: Option<ObjectId>,
    pub(super) operations: u64,
    pub(super) undone: bool,
    pub(super) description: Option<String>,
    pub(super) command: Option<Vec<String>>,
    pub(super) exit_code: Option<i32>,
    pub(super) sandbox_mode: Option<String>,
    pub(super) sandbox_backend: Option<String>,
    pub(super) network_policy: Option<String>,
}

/// Streams all standard [`RunSummary`] fields into a JSON object.
pub(super) fn write_run_summary_fields<S: JsonSink>(
    obj: &mut JsonObject<'_, S>,
    summary: &RunSummary,
) {
    let workload = summary.workload.as_deref().map(escape_cow);
    let ended_at = summary.ended_at.map(log::format_time);
    let end_op = summary.end_op.as_ref().map(ObjectId::render);
    obj.field_str("run_id", &summary.run_id);
    obj.field_opt_str("workload", workload.as_deref());
    obj.field_str("status", summary.status.as_str());
    obj.field_str("started_at", &log::format_time(summary.started_at));
    obj.field_opt_str("ended_at", ended_at.as_deref());
    obj.field_str("start_op", &summary.start_op.render());
    obj.field_opt_str("end_op", end_op.as_deref());
    obj.field_u64("operations", summary.operations);
    obj.field_bool("undone", summary.undone);
    obj.field_opt_u64("duration_secs", summary.duration_secs);
    write_metadata_json(
        obj,
        summary.description.as_deref(),
        summary.command.as_deref(),
        summary.exit_code,
    );
    obj.field_opt_str("sandbox", summary.sandbox_mode.as_deref());
    obj.field_opt_str("sandbox_backend", summary.sandbox_backend.as_deref());
    obj.field_opt_str("network", summary.network_policy.as_deref());
}

/// Writes the 32-character hex run ID followed by a newline to `path`
/// (resolved against the caller's working directory).
pub(super) fn write_run_id_file(
    ctx: &RunContext,
    path: &Path,
    run: &[u8; 16],
) -> Result<(), CliError> {
    let resolved = ctx.resolve_external(path);
    let content = format!("{}\n", hex::encode(run));
    fs::write(&resolved, content.as_bytes()).map_err(|e| CliError::io(resolved.as_path(), e))
}

/// Cleans up an unlaunched run after `--run-id-file` creation fails.
#[allow(clippy::too_many_arguments)]
pub(super) fn cleanup_after_run_id_file_error(
    ctx: &RunContext,
    repo: Repo,
    mut idx: OpIndex,
    device: Signer,
    agent: &Signer,
    active: std::fs::File,
    expiry: u64,
    isolated_workspace: Option<&(String, PathBuf)>,
) {
    if SystemClock.now() < expiry {
        let _ = end_unlaunched_run(&repo, &mut idx, agent);
    }
    drop(active);
    drop(idx);
    drop(repo);
    cleanup_isolated_workspace_on_launch_error(ctx, &device, isolated_workspace);
    drop(device);
}

/// Emits the direct `ord agent` completion output after the child exits and
/// run closure finishes:
/// - In `--json` mode, streams one `ordinality.cli.v1` success envelope to stdout.
/// - Otherwise, unless `--quiet` is active, writes a concise summary with next
///   commands to stderr.
pub(super) fn emit_run_completion(
    ctx: &RunContext,
    repo: &Repo,
    run: &[u8; 16],
    isolated_workspace: Option<&(String, PathBuf)>,
) -> Result<(), CliError> {
    if !ctx.is_json() && ctx.presentation().is_quiet() {
        return Ok(());
    }
    let idx = open_index_read_only(repo)?;
    let run_hex = hex::encode(run);
    let start = resolve_run(&idx, &run_hex)?;
    let end = run_end(&idx, start);
    let summary = summarize_run(repo, &idx, start, end)?;
    emit_run_summary(ctx, &summary, isolated_workspace)
}

fn emit_run_summary(
    ctx: &RunContext,
    summary: &RunSummary,
    isolated_workspace: Option<&(String, PathBuf)>,
) -> Result<(), CliError> {
    let run_prefix = log::prefix(&summary.run_id, log::RUN_PREFIX);
    let show_cmd = format!("ord agent show {run_prefix}");
    let diff_cmd = format!("ord agent diff {run_prefix}");
    let undo_cmd = format!("ord undo --run {run_prefix}");
    let promote_cmd = isolated_workspace.map(|_| format!("ord agent promote {run_prefix}"));

    if ctx.is_json() {
        return json::print_success_stream(ctx, "agent", |w| {
            w.object(|obj| {
                write_run_summary_fields(obj, summary);
                obj.field_str("run_prefix", run_prefix);
                obj.field_bool("isolated", isolated_workspace.is_some());
                let ws_name = isolated_workspace.map(|(name, _)| escape_cow(name.as_bytes()));
                let ws_path = isolated_workspace
                    .map(|(_, root)| escape_cow(root.as_os_str().as_encoded_bytes()));
                obj.field_opt_str("workspace", ws_name.as_deref());
                obj.field_opt_str("workspace_path", ws_path.as_deref());
                obj.field_object("next_commands", |next| {
                    next.field_str("show", &show_cmd);
                    next.field_str("diff", &diff_cmd);
                    next.field_str("undo", &undo_cmd);
                    next.field_opt_str("promote", promote_cmd.as_deref());
                });
            });
        });
    }

    let rendered = render_stderr_summary(
        summary,
        run_prefix,
        &show_cmd,
        &diff_cmd,
        &undo_cmd,
        promote_cmd.as_deref(),
        isolated_workspace,
        ctx.presentation().style(),
    );
    ctx.write_stderr(&rendered);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn render_stderr_summary(
    summary: &RunSummary,
    run_prefix: &str,
    show_cmd: &str,
    diff_cmd: &str,
    undo_cmd: &str,
    promote_cmd: Option<&str>,
    isolated_workspace: Option<&(String, PathBuf)>,
    style: crate::term::Style,
) -> String {
    let status_label = format_run_status_label(summary.status, summary.exit_code);
    let styled_status = style_run_status(summary.status, summary.exit_code, &status_label, style);
    let styled_prefix = style.change_id_unique(run_prefix);
    let mut out = String::new();
    let _ = writeln!(out, "agent run {styled_prefix} ({styled_status})");
    if let Some((ws_name, ws_root)) = isolated_workspace {
        let _ = writeln!(
            out,
            "  workspace: {} ({})",
            escape(ws_name.as_bytes()),
            escape(ws_root.as_os_str().as_encoded_bytes()),
        );
    }
    let _ = writeln!(out, "  next: {show_cmd} | {diff_cmd} | {undo_cmd}");
    if let Some(promote) = promote_cmd {
        let _ = writeln!(out, "  promote: {promote}");
    }
    out
}
