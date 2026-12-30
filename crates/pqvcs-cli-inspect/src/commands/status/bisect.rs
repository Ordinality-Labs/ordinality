//! Bisect-aware status summary, text banner, and JSON serialization for `ord status`.

use pqvcs_kernel::hash::ObjectId;

use super::{line, revision_full, revision_prefix};
use crate::commands::bisect::BisectState;
use crate::json::{JsonObject, JsonSink};
use crate::term::Style;

/// Active bisect session metadata included in [`super::StatusReport`].
pub(crate) struct BisectStatus {
    pub(super) state: &'static str,
    pub(super) original_revision: String,
    pub(super) original_revision_prefix: String,
    pub(super) checked_out_tree: ObjectId,
    pub(super) bad: String,
    pub(super) bad_prefix: String,
    pub(super) good_count: usize,
    pub(super) skipped_count: usize,
    pub(super) steps_count: usize,
    pub(super) current: Option<String>,
    pub(super) current_prefix: Option<String>,
    pub(super) culprit: Option<String>,
    pub(super) culprit_prefix: Option<String>,
}

impl BisectStatus {
    pub(crate) fn from_state(state: &BisectState) -> Self {
        let state_label = if state.culprit.is_some() {
            "isolated"
        } else if state.current.is_some() {
            "in_progress"
        } else {
            "ambiguous"
        };
        Self {
            state: state_label,
            original_revision: revision_full(&state.original_revision),
            original_revision_prefix: revision_prefix(&state.original_revision),
            checked_out_tree: state.checked_out_tree.clone(),
            bad: revision_full(&state.bad),
            bad_prefix: revision_prefix(&state.bad),
            good_count: state.good.len(),
            skipped_count: state.skipped.len(),
            steps_count: state.steps.len(),
            current: state.current.as_ref().map(revision_full),
            current_prefix: state.current.as_ref().map(revision_prefix),
            culprit: state.culprit.as_ref().map(revision_full),
            culprit_prefix: state.culprit.as_ref().map(revision_prefix),
        }
    }
}

pub(super) fn render_bisect_banner(out: &mut String, bisect: &BisectStatus, style: Style) {
    let summary = match (
        bisect.culprit_prefix.as_deref(),
        bisect.current_prefix.as_deref(),
    ) {
        (Some(culprit), _) => format!(
            "culprit isolated (culprit {culprit}, original {})",
            bisect.original_revision_prefix
        ),
        (None, Some(current)) => format!(
            "in progress (testing {current}, original {})",
            bisect.original_revision_prefix
        ),
        (None, None) => format!("ambiguous (original {})", bisect.original_revision_prefix),
    };
    line(out, &format!("{} {summary}", style.warning("bisect:")));
    line(
        out,
        &format!(
            "  {}",
            style.dim(
                "hint: run 'ord bisect status' for details or 'ord bisect reset' to return to your original working copy"
            )
        ),
    );
}

pub(crate) fn write_bisect_json<S: JsonSink>(obj: &mut JsonObject<'_, S>, bisect: &BisectStatus) {
    obj.field_str("state", bisect.state);
    obj.field_str("original_revision", &bisect.original_revision);
    obj.field_str("original_revision_prefix", &bisect.original_revision_prefix);
    obj.field_opt_str("current", bisect.current.as_deref());
    obj.field_opt_str("current_prefix", bisect.current_prefix.as_deref());
    obj.field_opt_str("culprit", bisect.culprit.as_deref());
    obj.field_opt_str("culprit_prefix", bisect.culprit_prefix.as_deref());
    obj.field_str("bad", &bisect.bad);
    obj.field_str("bad_prefix", &bisect.bad_prefix);
    obj.field_u64(
        "good_count",
        u64::try_from(bisect.good_count).unwrap_or(u64::MAX),
    );
    obj.field_u64(
        "skipped_count",
        u64::try_from(bisect.skipped_count).unwrap_or(u64::MAX),
    );
    obj.field_u64(
        "steps_count",
        u64::try_from(bisect.steps_count).unwrap_or(u64::MAX),
    );
}
