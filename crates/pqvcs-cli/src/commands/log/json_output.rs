//! JSON envelope output helpers for `ord log`.

use std::collections::HashMap;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::format::{normalize_op_type, render_git_operation, render_local_operation};
use super::{format_time, type_name, Listing, OpsQuery};
use crate::display::escape;
use crate::error::CliError;
use crate::json::{self, Json};
use crate::wc::tree::TreeCache;

pub(super) struct RevisionsJsonInput<'a> {
    pub(super) ordered: &'a [ObjectId],
    pub(super) effective_parents: &'a HashMap<ObjectId, Vec<ObjectId>>,
    pub(super) changes: &'a HashMap<ObjectId, Change>,
    pub(super) conflict_by_rev: &'a HashMap<ObjectId, bool>,
    pub(super) branch_map: &'a HashMap<ObjectId, Vec<String>>,
    pub(super) remote_map: &'a HashMap<ObjectId, Vec<String>>,
    pub(super) tag_map: &'a HashMap<ObjectId, Vec<String>>,
    pub(super) working_copy: Option<&'a ObjectId>,
}

impl<S: ObjectStore> Listing<'_, S> {
    pub(super) fn render_revisions_json(&mut self, input: &RevisionsJsonInput<'_>) -> String {
        let mut items = Vec::with_capacity(input.ordered.len());
        for id in input.ordered {
            let Some(change) = input.changes.get(id) else {
                continue;
            };
            let (time, signer, _tag) = self.revision_origin(id, change);
            let is_wc = input.working_copy == Some(id);
            let has_conflict = input.conflict_by_rev.get(id).copied().unwrap_or(false);
            let branches = input.branch_map.get(id).cloned().unwrap_or_default();
            let remotes = input.remote_map.get(id).cloned().unwrap_or_default();
            let tags = input.tag_map.get(id).cloned().unwrap_or_default();
            let parents = input
                .effective_parents
                .get(id)
                .map_or_else(Vec::new, |ps| ps.iter().map(ObjectId::render).collect());
            items.push(Json::Object(vec![
                ("change_id", Json::text(change.id.render())),
                ("revision", Json::text(id.render())),
                (
                    "parents",
                    Json::Array(parents.into_iter().map(Json::text).collect()),
                ),
                ("time", Json::Number(time)),
                ("timestamp", Json::text(format_time(time))),
                ("signer", Json::text(signer)),
                ("description", Json::text(escape(&change.description))),
                ("working_copy", Json::Bool(is_wc)),
                ("conflict", Json::Bool(has_conflict)),
                (
                    "branches",
                    Json::Array(branches.into_iter().map(Json::text).collect()),
                ),
                (
                    "remotes",
                    Json::Array(remotes.into_iter().map(Json::text).collect()),
                ),
                (
                    "tags",
                    Json::Array(tags.into_iter().map(Json::text).collect()),
                ),
            ]));
        }
        json::success(
            "log",
            Json::Object(vec![
                ("mode", Json::text("revisions")),
                ("revisions", Json::Array(items)),
            ]),
        )
    }

    /// Matching Operations in `ordinality.cli.v1` JSON format.
    pub(super) fn operations_json(&mut self, query: &OpsQuery<'_>) -> Result<String, CliError> {
        let want_op_type = query.op_type.map(normalize_op_type);
        let author_needle = query.author.map(str::to_lowercase);
        let mut tree_cache = TreeCache::new(self.repo.store());
        let mut items = Vec::new();
        for op in self.idx.ops().iter().rev() {
            if items.len() >= query.limit {
                break;
            }
            let op_type_label = type_name(op.op_type);
            if let Some(ref want) = want_op_type {
                if normalize_op_type(&op_type_label) != *want {
                    continue;
                }
            }
            let time = self.time(op);
            if let Some(since) = query.since_ms {
                if time < since {
                    continue;
                }
            }
            if let Some(until) = query.until_ms {
                if time > until {
                    continue;
                }
            }
            let signer = self.signer(op);
            if let Some(ref needle) = author_needle {
                let signer_matches = signer.to_lowercase().contains(needle);
                let run_matches = op
                    .run
                    .as_ref()
                    .is_some_and(|run| hex::encode(run).contains(needle));
                if !signer_matches && !run_matches {
                    continue;
                }
            }
            let detail = if matches!(op.op_type, op_type::GIT_IMPORT | op_type::GIT_EXPORT) {
                self.ensure_git_operations()?
                    .get(&op.position)
                    .map(|info| render_git_operation(op.op_type, info))
            } else {
                let created: &[ObjectId] = if !op.created.is_empty() {
                    op.created.as_slice()
                } else {
                    self.details
                        .get(&op.position)
                        .and_then(|d| d.outputs.get(1..))
                        .unwrap_or(&[])
                };
                render_local_operation(self.repo, &mut tree_cache, created)
            };
            items.push(Json::Object(vec![
                ("op_id", Json::text(op.op_id.render())),
                ("time", Json::Number(time)),
                ("timestamp", Json::text(format_time(time))),
                ("type", Json::text(op_type_label)),
                ("signer", Json::text(signer)),
                ("undone", Json::Bool(op.undone)),
                ("run_id", Json::opt_text(op.run.as_deref().map(hex::encode))),
                ("detail", Json::opt_text(detail)),
            ]));
        }
        if query.reverse {
            items.reverse();
        }
        Ok(json::success(
            "log",
            Json::Object(vec![
                ("mode", Json::text("ops")),
                ("operations", Json::Array(items)),
            ]),
        ))
    }
}

pub(super) fn empty_revisions_json() -> String {
    json::success(
        "log",
        Json::Object(vec![
            ("mode", Json::text("revisions")),
            ("revisions", Json::Array(Vec::new())),
        ]),
    )
}
