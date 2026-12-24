//! Output formatting for `ord save` (both human-readable and `ordinality.cli.v1` JSON).

use std::path::Path;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::ChangeId;

use crate::display::escape;
use crate::json::{self, Json};

const CHANGE_PREFIX_CHARS: usize = 8;

/// Input fields needed to render the `ord save` summary output.
pub(super) struct SaveOutput<'a> {
    pub change_id: &'a ChangeId,
    pub described_revision: &'a str,
    pub next_working_copy: &'a str,
    pub op: &'a ObjectId,
    pub description: &'a [u8],
    pub added: &'a [Vec<u8>],
    pub modified: &'a [Vec<u8>],
    pub deleted: &'a [Vec<u8>],
    pub proof_path: Option<&'a Path>,
}

/// Renders either the `ordinality.cli.v1` JSON envelope or the human-readable
/// summary line for `ord save`.
pub(super) fn render_save_output(input: &SaveOutput<'_>, as_json: bool) -> String {
    if as_json {
        return json::success(
            "save",
            Json::Object(vec![
                ("change_id", Json::text(input.change_id.render())),
                ("revision", Json::text(input.described_revision)),
                ("next_working_copy", Json::text(input.next_working_copy)),
                ("op_id", Json::text(input.op.render())),
                ("description", Json::text(escape(input.description))),
                (
                    "added",
                    Json::Array(input.added.iter().map(|p| Json::text(escape(p))).collect()),
                ),
                (
                    "modified",
                    Json::Array(
                        input
                            .modified
                            .iter()
                            .map(|p| Json::text(escape(p)))
                            .collect(),
                    ),
                ),
                (
                    "deleted",
                    Json::Array(
                        input
                            .deleted
                            .iter()
                            .map(|p| Json::text(escape(p)))
                            .collect(),
                    ),
                ),
                (
                    "proof",
                    Json::opt_text(input.proof_path.map(|p| p.display().to_string())),
                ),
            ]),
        );
    }

    let short_id: String = input
        .change_id
        .render()
        .chars()
        .take(CHANGE_PREFIX_CHARS)
        .collect();
    let mut text = format!(
        "saved {short_id} ({} added, {} modified, {} deleted)",
        input.added.len(),
        input.modified.len(),
        input.deleted.len(),
    );
    if !input.description.is_empty() {
        text.push_str(": ");
        text.push_str(&escape(input.description));
    }
    if let Some(path) = input.proof_path {
        text.push_str("\nproof ");
        text.push_str(&path.display().to_string());
    }
    text.push('\n');
    text
}
