//! Per-revision detail collection and row formatting for `ord log`.

use std::collections::HashMap;
use std::fmt::Write as _;

use pqvcs_cli_engine::commands::log_graph::{GraphNode, GraphRenderer};
use pqvcs_cli_engine::revset::RevsetContext;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::store::ObjectStore;

use super::super::follow::{
    follow_rename_detail_line, follow_revision_file_details, follow_revision_patch_lines,
    FollowRevInfo,
};
use super::super::format::classify_node;
use super::super::json_output::revision_patch_lines;
use super::super::line_range::{render_line_range_patch_lines, LineRangeRevInfo};
use super::super::template::TemplateState;
use super::super::{revision_file_details, Listing, RevisionQuery, RowDecorations};
use super::StreamDecorations;
use crate::display::utf8_or_escape;
use crate::error::CliError;
use crate::prefs::LogPlaceholder;
use crate::term::{Style, MIN_UNIQUE_PREFIX};
use crate::wc::tree::TreeCache;

impl<S: ObjectStore> Listing<'_, S> {
    /// Collects `--name-status`, `--stat`, `--patch`, or `-L` scoped hunk
    /// detail lines for one revision.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::commands::log) fn collect_revision_details(
        &self,
        change: &Change,
        changes: &mut HashMap<ObjectId, Change>,
        tree_cache: &mut TreeCache<'_>,
        follow_info: Option<&FollowRevInfo>,
        line_range_info: Option<&LineRangeRevInfo>,
        patch_filters: &[Vec<u8>],
        query: &RevisionQuery<'_>,
        style: Style,
    ) -> Result<Vec<String>, CliError> {
        let folding = self.repo.config().name_folding();
        let mut lines = if query.stat || query.name_status {
            if let Some(info) = follow_info {
                follow_revision_file_details(
                    self.store,
                    change,
                    changes,
                    tree_cache,
                    info,
                    folding,
                    query.name_status,
                    query.stat,
                    query.whitespace,
                    style,
                )?
            } else {
                revision_file_details(
                    self.repo,
                    change,
                    changes,
                    tree_cache,
                    query.name_status,
                    query.stat,
                    query.whitespace,
                    style,
                )?
            }
        } else {
            Vec::new()
        };
        if let Some(lr_info) = line_range_info {
            if !query.no_patch {
                lines.extend(render_line_range_patch_lines(
                    lr_info,
                    style,
                    query.patch_mode,
                ));
            }
        } else if query.patch {
            let patch_lines = if let Some(info) = follow_info {
                follow_revision_patch_lines(
                    self.store,
                    change,
                    changes,
                    tree_cache,
                    info,
                    folding,
                    query.whitespace,
                    style,
                    query.patch_mode,
                )?
            } else {
                revision_patch_lines(
                    self.repo,
                    self.store,
                    change,
                    changes,
                    patch_filters,
                    query.find_renames,
                    query.whitespace,
                    style,
                    query.patch_mode,
                )?
            };
            lines.extend(patch_lines);
        }
        Ok(lines)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn format_stream_row(
        &mut self,
        id: &ObjectId,
        parents: Vec<ObjectId>,
        is_last: bool,
        decorations: &StreamDecorations<'_>,
        follow_info: Option<&FollowRevInfo>,
        line_range_info: Option<&LineRangeRevInfo>,
        tpl_state: Option<&mut TemplateState<'_>>,
        query: &RevisionQuery<'_>,
        changes: &mut HashMap<ObjectId, Change>,
        tree_cache: &mut TreeCache<'_>,
        graph: Option<&mut GraphRenderer>,
        out: &mut String,
    ) -> Result<(), CliError> {
        let Some(change) = changes.get(id).cloned() else {
            return Ok(());
        };
        let style = self.presentation.style();
        let has_conflict = tree_cache.has_conflict(&change.tree).unwrap_or(false);
        let is_wc = decorations.working_copy == Some(id);
        let change_u = MIN_UNIQUE_PREFIX;
        let rev_u = MIN_UNIQUE_PREFIX;

        let want_line_range_patch = line_range_info.is_some() && !query.no_patch;
        let details = if query.stat || query.name_status || query.patch || want_line_range_patch {
            self.collect_revision_details(
                &change,
                changes,
                tree_cache,
                follow_info,
                line_range_info,
                &decorations.patch_filters,
                query,
                style,
            )?
        } else if query.template.is_none()
            && let Some(line) = follow_info.and_then(|info| follow_rename_detail_line(info, style))
        {
            vec![line]
        } else {
            Vec::new()
        };

        let branches = decorations
            .branch_map
            .get(id)
            .map_or(&[][..], Vec::as_slice);
        let tags = decorations.tag_map.get(id).map_or(&[][..], Vec::as_slice);
        let tpl_pair = if let Some((template, state)) = query.template.zip(tpl_state) {
            state.set_stream_conflict(has_conflict);
            if template.uses_placeholder(LogPlaceholder::Empty)
                && self.is_revision_empty(id, changes)?
            {
                state.mark_empty(id.clone());
            }
            Some((template, state))
        } else {
            None
        };

        if let Some(renderer) = graph {
            let remotes = decorations
                .remote_map
                .get(id)
                .map_or(&[][..], Vec::as_slice);
            let is_agent = self.idx.creator(id).is_some_and(|op| op.run.is_some());
            let kind = classify_node(is_wc, has_conflict, is_agent);
            let row = match tpl_pair {
                Some((template, state)) => {
                    self.render_template(template, state, id, &change, change_u, rev_u)?
                }
                None => self.revision_row_with_prefixes(
                    id,
                    &change,
                    RowDecorations {
                        branches,
                        remotes,
                        tags,
                        has_conflict,
                        show_signature: query.show_signature,
                    },
                    change_u,
                    rev_u,
                )?,
            };
            let node = GraphNode {
                id: id.clone(),
                parents,
                kind,
                has_conflict,
                row,
                details,
            };
            renderer.render_node(&node, is_last, out);
        } else {
            if let Some((template, state)) = tpl_pair {
                let row = self.render_template(template, state, id, &change, change_u, rev_u)?;
                let _ = writeln!(out, "{row}");
            } else {
                let marker = if is_wc {
                    if has_conflict {
                        style.conflict("@")
                    } else {
                        style.working_copy("@")
                    }
                } else {
                    " ".to_owned()
                };
                let row = self.revision_row_with_prefixes(
                    id,
                    &change,
                    RowDecorations {
                        has_conflict,
                        show_signature: query.show_signature,
                        ..RowDecorations::default()
                    },
                    change_u,
                    rev_u,
                )?;
                let _ = writeln!(out, "{marker} {row}");
            }
            for line in &details {
                let _ = writeln!(out, "  {line}");
            }
        }
        Ok(())
    }
}

impl<S: ObjectStore> RevsetContext for Listing<'_, S> {
    fn author_fields(&mut self, id: &ObjectId) -> Result<Vec<String>, CliError> {
        let signer = self.revision_signer(id);
        let mut fields = vec![signer];
        if let Some(identity) = self.observed_identity(id)? {
            fields.push(utf8_or_escape(&identity.author).into_owned());
        }
        Ok(fields)
    }

    fn is_mine(&mut self, id: &ObjectId) -> Result<bool, CliError> {
        let Some(op) = self.idx.creator(id) else {
            return Ok(false);
        };
        Ok(op.run.is_none() && self.you.as_ref() == Some(&op.signer))
    }

    fn agent_fields(&mut self, id: &ObjectId) -> Result<Option<Vec<String>>, CliError> {
        let Some(op) = self.idx.creator(id) else {
            return Ok(None);
        };
        let Some(run) = op.run.clone() else {
            return Ok(None);
        };
        let mut fields = vec![hex::encode(&run), self.signer(op)];
        if let Some(workload) = self.workload(op, &run) {
            fields.push(utf8_or_escape(&workload).into_owned());
        }
        Ok(Some(fields))
    }
}
