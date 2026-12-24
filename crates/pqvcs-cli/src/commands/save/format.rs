//! Output formatting helpers for `ord save`.

use std::path::Path;

use super::TreeDiffSummary;
use crate::display::escape;
use crate::term::Style;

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
    if let Some(path) = proof_path {
        text.push('\n');
        text.push_str(&style.header("proof"));
        text.push(' ');
        text.push_str(&style.path(&escape(path.as_os_str().as_encoded_bytes())));
    }
    text.push('\n');
    text
}

pub(super) fn save_editor_template(diff: &TreeDiffSummary) -> String {
    let mut out = String::from(
        "\n# Please enter the description for your change. Lines starting\n\
         # with '#' will be ignored, and an empty message aborts the save.\n#\n\
         # Changes to be saved:\n",
    );
    if diff.added.is_empty() && diff.modified.is_empty() && diff.deleted.is_empty() {
        out.push_str("#   (no file changes)\n");
    } else {
        for path in &diff.added {
            out.push_str(&format!("#   A {}\n", escape(path)));
        }
        for path in &diff.modified {
            out.push_str(&format!("#   M {}\n", escape(path)));
        }
        for path in &diff.deleted {
            out.push_str(&format!("#   D {}\n", escape(path)));
        }
    }
    out
}
