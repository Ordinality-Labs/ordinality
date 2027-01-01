//! Rehearsal JSON serialization helper for `ord pr check --json`.

use pqvcs_cli_rehearse::rehearse::{BranchRehearsalReport, Completion, PairClass};

use crate::json::{JsonObject, JsonSink};

/// Writes the per-branch `"rehearsal"` JSON object for `ord pr check --json`.
pub(super) fn write_rehearsal_json<S: JsonSink>(
    r: &mut JsonObject<'_, S>,
    rehearsal: &BranchRehearsalReport,
) {
    match &rehearsal.base {
        Some(pin) => r.field_object("base", |base_obj| {
            base_obj.field_str("head", &pin.head);
            base_obj.field_str("tree", &pin.tree);
        }),
        None => r.field_null("base"),
    }
    r.field_opt_str("head", rehearsal.head.as_deref());
    r.field_str("head_state", rehearsal.head_state.label());
    r.field_opt_str("head_reason", rehearsal.head_reason.as_deref());
    match &rehearsal.completion {
        Completion::Complete => {
            r.field_str("completion", "complete");
            r.field_null("incomplete_reason");
        }
        Completion::Incomplete(msg) => {
            r.field_str("completion", "incomplete");
            r.field_str("incomplete_reason", msg);
        }
    }
    r.field_array("base_conflicts", |c_arr| {
        for c in &rehearsal.base_conflicts {
            c_arr.object(|co| {
                co.field_str("path", &c.path);
                co.field_str("kind", c.kind);
            });
        }
    });
    r.field_array("siblings", |s_arr| {
        for sib in &rehearsal.siblings {
            s_arr.object(|so| {
                so.field_str("spec", &sib.spec);
                so.field_opt_str("head", sib.head.as_deref());
                so.field_str("state", sib.state.label());
                so.field_opt_str("pair_class", sib.pair_class.map(PairClass::label));
                so.field_array("shared_paths", |sp| {
                    for p in &sib.shared_paths {
                        sp.str(p);
                    }
                });
                so.field_array("conflicts", |c_arr| {
                    for c in &sib.conflicts {
                        c_arr.object(|co| {
                            co.field_str("path", &c.path);
                            co.field_str("kind", c.kind);
                        });
                    }
                });
                so.field_opt_str("reason", sib.reason.as_deref());
            });
        }
    });
}
