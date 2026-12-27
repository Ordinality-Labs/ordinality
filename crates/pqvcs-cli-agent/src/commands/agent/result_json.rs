//! Atomic `--result-json <PATH>` summary serialization and shared run-summary
//! JSON field formatting for `ord agent`.

use std::path::Path;

use pqvcs_kernel::hash::ObjectId;

use super::metadata::write_metadata_json;
use super::scope::{delegation_scope_patterns, write_scope_json};
use super::{
    changed_summary_by_run, decode_record, resolve_run, run_end, summarize_run, RunSummary,
};
use crate::commands::{log, open_index_read_only, RunContext};
use crate::error::CliError;
use crate::json::{self, JsonObject, JsonSink};
use crate::repo::Repo;

/// Writes the `--result-json <PATH>` file when requested on `ord agent`.
pub(super) fn maybe_write(
    repo: &Repo,
    run: &[u8; 16],
    path: Option<&Path>,
    ctx: &RunContext,
    end_result: &Result<(), CliError>,
) -> Result<(), CliError> {
    let Some(path) = path else {
        return Ok(());
    };
    let dest = ctx.resolve_external(path);
    let delegation_expired = matches!(end_result, Err(CliError::AgentWindow));
    write_agent_result_json(repo, run, &dest, delegation_expired)
}

/// Writes an atomic `ordinality.cli.v1` JSON run summary file for a finished
/// `ord agent --result-json <PATH>` run without touching child stdout/stderr.
fn write_agent_result_json(
    repo: &Repo,
    run: &[u8; 16],
    dest: &Path,
    delegation_expired: bool,
) -> Result<(), CliError> {
    let idx = open_index_read_only(repo)?;
    let run_id_hex = hex::encode(run);
    let start = resolve_run(&idx, &run_id_hex)?;
    let end = run_end(&idx, start);
    let summary = summarize_run(repo, &idx, start, end)?;
    let changes = changed_summary_by_run(repo, &idx, start, end)?;
    let start_record = decode_record(&idx, start.position)?;
    let scope_patterns = start
        .run
        .as_deref()
        .zip(start_record.delegation.as_deref())
        .and_then(|(run_bytes, named)| log::read_delegation_record(repo, run_bytes, named))
        .map(|record| delegation_scope_patterns(&record, &repo.config().repository));

    let body = json::success_stream("agent", 1024, |w| {
        w.object(|obj| {
            write_run_summary_fields(obj, &summary);
            obj.field_bool("delegation_expired", delegation_expired);
            write_scope_json(obj, scope_patterns.as_ref());
            obj.field_array("changed_paths", |arr| {
                for change in &changes {
                    let path = crate::display::escape_cow(&change.path);
                    arr.str(&path);
                }
            });
        });
    });

    pqvcs_cli_runtime::trust::write_atomic(dest, body.as_bytes(), false)
}

/// Writes the shared run-summary fields used by `ord agent list`, `show`, and
/// `--result-json`.
pub(super) fn write_run_summary_fields<S: JsonSink>(
    obj: &mut JsonObject<'_, S>,
    summary: &RunSummary,
) {
    let workload = summary.workload.as_deref().map(crate::display::escape_cow);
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
}
