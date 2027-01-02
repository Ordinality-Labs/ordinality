//! Shared dispatch helpers for streaming JSON or text `ord log` revision output.

use std::collections::HashMap;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;

use super::super::RunContext;
use super::follow::FollowRevInfo;
use super::json_output::print_empty_revisions_json;
use super::line_range::LineRangeRevInfo;
use super::shortlog::print_empty_shortlog_json;
use super::{empty_format_output, Listing, RevisionQuery};
use crate::error::CliError;
use crate::term::Presentation;
use crate::wc::tree::TreeCache;

fn emit_json_with_fallback(
    presentation: Presentation,
    json_ctx: Option<&RunContext>,
    emit: &mut impl FnMut(&str) -> Result<bool, CliError>,
    write: impl FnOnce(&RunContext) -> Result<(), CliError>,
) -> Result<(), CliError> {
    if let Some(ctx) = json_ctx {
        return write(ctx);
    }
    let buf = pqvcs_cli_runtime::run_context::OutputBuffer::new();
    let ctx = RunContext::without_directory(presentation).with_output_buffers(
        buf.clone(),
        pqvcs_cli_runtime::run_context::OutputBuffer::new(),
    );
    write(&ctx)?;
    let rendered = String::from_utf8_lossy(&buf.take_bytes()).into_owned();
    if !rendered.is_empty() {
        let _ = emit(&rendered)?;
    }
    Ok(())
}

pub(super) fn emit_empty_revisions(
    query: &RevisionQuery<'_>,
    json_ctx: Option<&RunContext>,
    emit: &mut impl FnMut(&str) -> Result<bool, CliError>,
) -> Result<(), CliError> {
    if query.json {
        return emit_json_with_fallback(Presentation::plain(), json_ctx, emit, |ctx| {
            if query.shortlog {
                print_empty_shortlog_json(ctx)
            } else {
                print_empty_revisions_json(ctx)
            }
        });
    }
    if query.shortlog {
        return Ok(());
    }
    let out = empty_format_output(query.format, crate::commands::log_export::ExportMode::Log);
    if !out.is_empty() {
        let _ = emit(&out)?;
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn empty_revisions_output(query: &RevisionQuery<'_>) -> String {
    let mut out = String::new();
    let _ = emit_empty_revisions(query, None, &mut |chunk| {
        out.push_str(chunk);
        Ok(true)
    });
    out
}

#[cfg(test)]
impl<S: ObjectStore> Listing<'_, S> {
    pub(super) fn finish_eager_selection_string(
        &mut self,
        selected: std::collections::HashSet<ObjectId>,
        view: Option<&View>,
        query: &RevisionQuery<'_>,
        changes: &mut HashMap<ObjectId, Change>,
    ) -> Result<String, CliError> {
        let mut out = String::new();
        self.finish_eager_selection(selected, view, query, changes, None, &mut |chunk| {
            out.push_str(chunk);
            Ok(true)
        })?;
        Ok(out)
    }
}

impl<S: ObjectStore> Listing<'_, S> {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn emit_rendered_revisions(
        &mut self,
        ordered: &[ObjectId],
        effective_parents: &HashMap<ObjectId, Vec<ObjectId>>,
        changes: &mut HashMap<ObjectId, Change>,
        view: Option<&View>,
        query: &RevisionQuery<'_>,
        follow_info: Option<&HashMap<ObjectId, FollowRevInfo>>,
        line_range_info: Option<&HashMap<ObjectId, LineRangeRevInfo>>,
        tree_cache: &mut TreeCache<'_>,
        json_ctx: Option<&RunContext>,
        emit: &mut impl FnMut(&str) -> Result<bool, CliError>,
    ) -> Result<(), CliError> {
        if query.json {
            let presentation = self.presentation;
            return emit_json_with_fallback(presentation, json_ctx, emit, |ctx| {
                if query.shortlog {
                    self.print_shortlog_json(ordered, changes, query, ctx)
                } else {
                    self.print_revisions_json(
                        ordered,
                        effective_parents,
                        changes,
                        view,
                        query,
                        follow_info,
                        line_range_info,
                        tree_cache,
                        ctx,
                    )
                }
            });
        }
        let rendered = self.render_revisions(
            ordered,
            effective_parents,
            changes,
            view,
            query,
            follow_info,
            line_range_info,
            tree_cache,
        )?;
        if !rendered.is_empty() {
            let _ = emit(&rendered)?;
        }
        Ok(())
    }
}
