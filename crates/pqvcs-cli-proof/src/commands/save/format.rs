//! Output formatting helpers for `ord save`.

use std::path::Path;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::ChangeId;

use super::template::TreeDiffSummary;
use super::SAVE_JSON_SCHEMA;
use crate::display::{escape, utf8_or_escape};
use crate::json;
use crate::term::Style;

/// Additional replay details rendered after the main `ord save --amend`
/// confirmation line.
#[derive(Default)]
pub(super) struct SaveReplayDisplay<'a> {
    pub(super) replayed_descendants: usize,
    pub(super) moved_branches: &'a [Vec<u8>],
    pub(super) conflict_summary: Option<&'a str>,
}

/// Formats the `pqvcs/save/v1` JSON payload for a completed `ord save`.
#[allow(clippy::too_many_arguments)]
pub(super) fn format_save_json(
    op: &ObjectId,
    saved_change_id: &ChangeId,
    revision: &ObjectId,
    working_copy: &ObjectId,
    description: &[u8],
    diff: &TreeDiffSummary,
    proof_path: Option<&Path>,
    replayed_count: usize,
    moved_branches: &[Vec<u8>],
    conflicted_revs: &[(ObjectId, Vec<Vec<u8>>)],
) -> String {
    json::success_stream("save", 384, |w| {
        w.object(|obj| {
            obj.field_str("schema", SAVE_JSON_SCHEMA);
            obj.field_bool("dry_run", false);
            obj.field_str("op_id", &op.render());
            obj.field_str("change_id", &saved_change_id.render());
            obj.field_str("revision", &revision.render());
            obj.field_str("working_copy", &working_copy.render());
            obj.field_str("description", &String::from_utf8_lossy(description));
            obj.field_object("summary", |sum| {
                sum.field_u64("added", diff.added.len() as u64);
                sum.field_u64("modified", diff.modified.len() as u64);
                sum.field_u64("deleted", diff.deleted.len() as u64);
            });
            obj.field_array("added", |arr| {
                for p in &diff.added {
                    arr.str(&String::from_utf8_lossy(p));
                }
            });
            obj.field_array("modified", |arr| {
                for p in &diff.modified {
                    arr.str(&String::from_utf8_lossy(p));
                }
            });
            obj.field_array("deleted", |arr| {
                for p in &diff.deleted {
                    arr.str(&String::from_utf8_lossy(p));
                }
            });
            match proof_path {
                Some(path) => obj.field_str("proof_path", &path.to_string_lossy()),
                None => obj.field_null("proof_path"),
            }
            obj.field_u64("replayed_descendants", replayed_count as u64);
            obj.field_array("moved_branches", |arr| {
                for name in moved_branches {
                    arr.str(&String::from_utf8_lossy(name));
                }
            });
            obj.field_array("conflicts", |arr| {
                for (rev_id, paths) in conflicted_revs {
                    arr.object(|item| {
                        item.field_str("revision", &rev_id.render());
                        item.field_array("paths", |p_arr| {
                            for p in paths {
                                p_arr.str(&utf8_or_escape(p));
                            }
                        });
                    });
                }
            });
        });
    })
}

#[cfg(test)]
pub(super) fn format_save_confirmation(
    short_id: &str,
    added: usize,
    modified: usize,
    deleted: usize,
    description: &[u8],
    proof_path: Option<&Path>,
    style: Style,
) -> String {
    format_save_confirmation_with_verb(
        "saved",
        short_id,
        added,
        modified,
        deleted,
        description,
        proof_path,
        &SaveReplayDisplay::default(),
        style,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn format_save_confirmation_with_verb(
    verb: &str,
    short_id: &str,
    added: usize,
    modified: usize,
    deleted: usize,
    description: &[u8],
    proof_path: Option<&Path>,
    replay: &SaveReplayDisplay<'_>,
    style: Style,
) -> String {
    let mut text = format!(
        "{} {} ({}, {}, {})",
        style.ok(verb),
        style.change_id_unique(short_id),
        style.added(&format!("{added} added")),
        style.modified(&format!("{modified} modified")),
        style.deleted(&format!("{deleted} deleted")),
    );
    if !description.is_empty() {
        text.push_str(": ");
        text.push_str(&escape(description));
    }
    if replay.replayed_descendants > 0 {
        let line = format!(
            "replayed {} {}",
            replay.replayed_descendants,
            if replay.replayed_descendants == 1 {
                "descendant"
            } else {
                "descendants"
            }
        );
        text.push('\n');
        text.push_str(&style.dim(&line));
        for name in replay.moved_branches {
            text.push('\n');
            text.push_str(&style.dim(&format!("moved branch {}", escape(name))));
        }
    }
    if let Some(path) = proof_path {
        text.push('\n');
        text.push_str(&style.header("proof"));
        text.push(' ');
        text.push_str(&style.path(&escape(path.as_os_str().as_encoded_bytes())));
    }
    text.push('\n');
    if let Some(conflicts) = replay.conflict_summary {
        text.push_str(conflicts);
    }
    text
}
