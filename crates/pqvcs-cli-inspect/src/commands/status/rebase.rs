//! Paused-rebase status summary, text banner, and JSON serialization for `ord status`.

use pqvcs_cli_engine::commands::rebase_state::RebaseState;

use super::{line, revision_full, revision_prefix};
use crate::json::{JsonObject, JsonSink};
use crate::term::Style;

/// Active paused interactive rebase metadata included in [`super::StatusReport`].
pub(crate) struct RebaseStatus {
    pub(crate) state: &'static str,
    pub(crate) current_head: String,
    pub(crate) current_head_prefix: String,
    pub(crate) original_view: String,
    pub(crate) original_view_prefix: String,
    pub(crate) remaining_steps: usize,
}

impl RebaseStatus {
    pub(super) fn from_state(state: &RebaseState) -> Self {
        Self {
            state: "paused",
            current_head: revision_full(&state.current_head),
            current_head_prefix: revision_prefix(&state.current_head),
            original_view: revision_full(&state.original_view_id),
            original_view_prefix: revision_prefix(&state.original_view_id),
            remaining_steps: state.remaining.len(),
        }
    }
}

pub(super) fn render_rebase_banner(out: &mut String, rebase: &RebaseStatus, style: Style) {
    let noun = if rebase.remaining_steps == 1 {
        "step"
    } else {
        "steps"
    };
    let summary = format!(
        "paused (head {}, {} remaining {noun})",
        rebase.current_head_prefix, rebase.remaining_steps
    );
    line(out, &format!("{} {summary}", style.warning("rebase:")));
    line(
        out,
        &format!(
            "  {}",
            style.dim(
                "hint: run 'ord rebase --continue' to resume or 'ord rebase --abort' to restore your original view"
            )
        ),
    );
}

pub(crate) fn write_rebase_json<S: JsonSink>(obj: &mut JsonObject<'_, S>, rebase: &RebaseStatus) {
    obj.field_str("state", rebase.state);
    obj.field_str("current_head", &rebase.current_head);
    obj.field_str("current_head_prefix", &rebase.current_head_prefix);
    obj.field_str("original_view", &rebase.original_view);
    obj.field_str("original_view_prefix", &rebase.original_view_prefix);
    obj.field_u64(
        "remaining_steps",
        u64::try_from(rebase.remaining_steps).unwrap_or(u64::MAX),
    );
    obj.field_str("continue_command", "ord rebase --continue");
    obj.field_str("abort_command", "ord rebase --abort");
}
