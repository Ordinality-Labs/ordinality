//! JSON serializers for `ord resolve --json`.

use std::path::Path;

use pqvcs_kernel::hash::ObjectId;

use crate::display::escape;
use crate::json::{self, Json};
use crate::wc::conflict::{self, ConflictSummary};

/// Renders an empty conflict list in `ordinality.cli.v1`.
pub(super) fn render_empty_list(revision: &ObjectId) -> String {
    json::success(
        "resolve",
        Json::Object(vec![
            ("mode", Json::text("list")),
            ("revision", Json::text(revision.render())),
            ("conflicts", Json::Array(Vec::new())),
        ]),
    )
}

/// Renders one conflict item for `ord resolve --list --json`.
pub(super) fn conflict_item(path: &[u8], summary: &ConflictSummary, modified: bool) -> Json {
    let mut sides = Vec::new();
    if summary.is_multi_sided() {
        for (idx, side) in summary.adds.iter().enumerate() {
            sides.push(Json::Object(vec![
                (
                    "label",
                    Json::text(format!("side {}", idx.saturating_add(1))),
                ),
                ("detail", Json::text(side.render_detailed())),
            ]));
        }
        for (idx, base) in summary.bases.iter().enumerate() {
            sides.push(Json::Object(vec![
                (
                    "label",
                    Json::text(format!("base {}", idx.saturating_add(1))),
                ),
                ("detail", Json::text(base.render_detailed())),
            ]));
        }
    } else {
        let (cur_label, base_label, oth_label) = conflict::side_labels(summary.origin);
        sides.push(Json::Object(vec![
            ("label", Json::text(cur_label)),
            ("detail", Json::text(summary.current.render_detailed())),
        ]));
        sides.push(Json::Object(vec![
            ("label", Json::text(base_label)),
            ("detail", Json::text(summary.after.render_detailed())),
        ]));
        sides.push(Json::Object(vec![
            ("label", Json::text(oth_label)),
            ("detail", Json::text(summary.before.render_detailed())),
        ]));
    }
    Json::Object(vec![
        ("path", Json::text(escape(path))),
        ("kind", Json::text(summary.kind.as_str())),
        (
            "origin",
            match conflict::origin_label(summary.origin) {
                Some(origin) => Json::text(origin),
                None => Json::Null,
            },
        ),
        (
            "hunk_count",
            match summary.hunk_count {
                Some(hunks) => Json::Number(hunks as u64),
                None => Json::Null,
            },
        ),
        ("modified_on_disk", Json::Bool(modified)),
        ("multi_sided", Json::Bool(summary.is_multi_sided())),
        ("sides", Json::Array(sides)),
    ])
}

/// Renders the conflict list envelope for `ord resolve --list --json`.
pub(super) fn render_list(revision: &ObjectId, items: Vec<Json>) -> String {
    json::success(
        "resolve",
        Json::Object(vec![
            ("mode", Json::text("list")),
            ("revision", Json::text(revision.render())),
            ("conflicts", Json::Array(items)),
        ]),
    )
}

/// Renders the result of `ord resolve --extract --json`.
pub(super) fn render_extract(
    revision: &ObjectId,
    path: &[u8],
    side_label: &str,
    dest: &Path,
) -> String {
    json::success(
        "resolve",
        Json::Object(vec![
            ("mode", Json::text("extract")),
            ("revision", Json::text(revision.render())),
            ("path", Json::text(escape(path))),
            ("side", Json::text(side_label)),
            (
                "destination",
                Json::text(escape(dest.as_os_str().as_encoded_bytes())),
            ),
        ]),
    )
}

/// Renders the result of `ord resolve --take` / `--mark-resolved` in JSON mode.
pub(super) fn render_applied(
    mode_label: &str,
    op: &ObjectId,
    resolved_id: &ObjectId,
    working_copy: &ObjectId,
    resolved_details: &[(Vec<u8>, String)],
    warnings: Vec<String>,
) -> String {
    let resolved_json = resolved_details
        .iter()
        .map(|(path, detail)| {
            Json::Object(vec![
                ("path", Json::text(escape(path))),
                ("detail", Json::text(detail.clone())),
            ])
        })
        .collect();
    let mut fields = vec![
        ("mode", Json::text(mode_label)),
        ("op_id", Json::text(op.render())),
        ("revision", Json::text(resolved_id.render())),
        ("working_copy", Json::text(working_copy.render())),
        ("resolved", Json::Array(resolved_json)),
    ];
    if !warnings.is_empty() {
        fields.push((
            "warnings",
            Json::Array(warnings.into_iter().map(Json::text).collect()),
        ));
    }
    json::success("resolve", Json::Object(fields))
}
