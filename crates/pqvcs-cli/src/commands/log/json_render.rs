//! JSON serializers for `ord log --json` and `ord log --ops --json`.

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;

use crate::display::escape;
use crate::json::{self, Json};
use crate::term::format_utc_time;

/// Inputs for serializing a single revision entry in `ord log --json`.
pub(super) struct RevisionJsonRow<'a> {
    pub(super) id: &'a ObjectId,
    pub(super) change: &'a Change,
    pub(super) time: u64,
    pub(super) signer: String,
    pub(super) is_wc: bool,
    pub(super) has_conflict: bool,
    pub(super) git_commit: Option<String>,
    pub(super) branches: Option<&'a Vec<String>>,
    pub(super) remotes: Option<&'a Vec<String>>,
    pub(super) tags: Option<&'a Vec<String>>,
    pub(super) details: Option<&'a Vec<String>>,
}

/// Renders an empty revision list envelope for `ord log --json`.
pub(super) fn render_empty_revisions() -> String {
    json::success(
        "log",
        Json::Object(vec![
            ("mode", Json::text("revisions")),
            ("revisions", Json::Array(Vec::new())),
        ]),
    )
}

/// Renders a single revision entry as a `Json::Object`.
pub(super) fn revision_row(row: RevisionJsonRow<'_>) -> Json {
    let parents = row
        .change
        .parents
        .iter()
        .map(|p| Json::text(p.render()))
        .collect();
    let branches = row
        .branches
        .map_or_else(Vec::new, |v| v.iter().cloned().map(Json::text).collect());
    let remotes = row
        .remotes
        .map_or_else(Vec::new, |v| v.iter().cloned().map(Json::text).collect());
    let tags = row
        .tags
        .map_or_else(Vec::new, |v| v.iter().cloned().map(Json::text).collect());
    let mut fields = vec![
        ("change_id", Json::text(row.change.id.render())),
        ("revision", Json::text(row.id.render())),
        ("parents", Json::Array(parents)),
        ("time_ms", Json::Number(row.time)),
        ("time", Json::text(format_utc_time(row.time))),
        ("signer", Json::text(row.signer)),
        ("description", Json::text(escape(&row.change.description))),
        ("working_copy", Json::Bool(row.is_wc)),
        ("conflicted", Json::Bool(row.has_conflict)),
        ("branches", Json::Array(branches)),
        ("remote_branches", Json::Array(remotes)),
        ("tags", Json::Array(tags)),
        (
            "git_commit",
            match row.git_commit {
                Some(commit) => Json::text(commit),
                None => Json::Null,
            },
        ),
    ];
    if let Some(details) = row.details {
        fields.push((
            "details",
            Json::Array(details.iter().cloned().map(Json::text).collect()),
        ));
    }
    Json::Object(fields)
}

/// Wraps rendered revision rows in the `ordinality.cli.v1` envelope.
pub(super) fn render_revisions(rows: Vec<Json>) -> String {
    json::success(
        "log",
        Json::Object(vec![
            ("mode", Json::text("revisions")),
            ("revisions", Json::Array(rows)),
        ]),
    )
}

/// Renders operation-log entries in the `ordinality.cli.v1` envelope.
pub(super) fn render_ops(
    matched: Vec<(String, String, u64, String, String, String, bool)>,
) -> String {
    let items = matched
        .into_iter()
        .map(
            |(_op_hex, op_render, time, op_type_label, signer, detail, is_undone)| {
                Json::Object(vec![
                    ("op_id", Json::text(op_render)),
                    ("time_ms", Json::Number(time)),
                    ("time", Json::text(format_utc_time(time))),
                    ("op_type", Json::text(op_type_label)),
                    ("signer", Json::text(signer)),
                    ("undone", Json::Bool(is_undone)),
                    ("detail", Json::text(detail.trim().to_owned())),
                ])
            },
        )
        .collect();
    json::success(
        "log",
        Json::Object(vec![
            ("mode", Json::text("ops")),
            ("operations", Json::Array(items)),
        ]),
    )
}
