//! Output and dry-run formatting for `ord switch`, `ord next`, and `ord prev`.

use std::fmt::Write as _;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::json::{JsonObject, JsonSink};

use super::super::log::{hex_prefix, prefix, CHANGE_PREFIX, HEX_PREFIX};
use super::SwitchPlan;
use crate::display::escape;
use crate::head::LocalHead;
use crate::json;
use crate::term::Style;
use crate::wc::checkout;

fn write_head_json<S: JsonSink>(obj: &mut JsonObject<'_, S>, head: &LocalHead) {
    match head {
        LocalHead::Attached(name) => {
            obj.field_str("state", "attached");
            obj.field_str("branch", &escape(name));
        }
        LocalHead::Detached => {
            obj.field_str("state", "detached");
            obj.field_null("branch");
        }
    }
}

pub(super) fn write_switch_target_json<S: JsonSink>(
    obj: &mut JsonObject<'_, S>,
    plan: &SwitchPlan,
) {
    obj.field_object("head", |h| write_head_json(h, &plan.next_head));
    obj.field_bool("created_branch", plan.created_branch);
    obj.field_str("revision", &format_object_id(&plan.target_rev));
    obj.field_str("change_id", &plan.target_change.id.render());
}

pub(super) fn write_switch_edits_json<S: JsonSink>(obj: &mut JsonObject<'_, S>, plan: &SwitchPlan) {
    let orphan_cid = plan.orphaned.as_ref().map(|o| o.change_id.render());
    let orphan_rev = plan
        .orphaned
        .as_ref()
        .map(|o| format_object_id(&o.revision));
    obj.field_bool("carried_edits", plan.carried_edits);
    obj.field_opt_str("orphaned_change_id", orphan_cid.as_deref());
    obj.field_opt_str("orphaned_revision", orphan_rev.as_deref());
    obj.field_array("conflicts", |a| {
        for p in &plan.conflicts {
            a.str(&escape(p));
        }
    });
}

fn format_object_id(id: &ObjectId) -> String {
    format!("{}:{}", id.alg().name(), hex::encode(id.digest()))
}

pub(super) fn format_target_subject(description: &[u8]) -> Option<String> {
    let first_line = description
        .split(|&b| b == b'\n')
        .next()
        .unwrap_or_default();
    let trimmed = first_line.trim_ascii();
    if trimmed.is_empty() {
        return None;
    }
    let escaped = escape(trimmed);
    let subject = escaped.trim();
    if subject.is_empty() {
        None
    } else {
        Some(subject.to_owned())
    }
}

pub(super) fn format_dry_run_header(plan: &SwitchPlan) -> String {
    let change_id = plan.target_change.id.render();
    let change = prefix(&change_id, CHANGE_PREFIX);
    let rev = hex_prefix(plan.target_rev.digest(), HEX_PREFIX);
    let mut header = if plan.edit_in_place {
        format!("would edit {change} {rev} in place")
    } else {
        match &plan.next_head {
            LocalHead::Attached(name) if plan.created_branch => match &plan.upstream {
                Some(up) => format!(
                    "would create and switch to branch {} at {change} {rev} (tracking {})",
                    escape(name),
                    escape(up.display.as_bytes()),
                ),
                None => format!(
                    "would create and switch to branch {} at {change} {rev}",
                    escape(name)
                ),
            },
            LocalHead::Attached(name) => {
                format!("would switch to branch {} at {change} {rev}", escape(name))
            }
            LocalHead::Detached => format!("would detach HEAD at {change} {rev}"),
        }
    };
    if let Some(subject) = format_target_subject(&plan.target_change.description) {
        header.push_str(": ");
        header.push_str(&subject);
    }
    header
}

pub(super) fn append_dry_run_footers(out: &mut String, plan: &SwitchPlan, style: Style) {
    if plan.carried_edits {
        let _ = writeln!(
            out,
            "{}",
            style.dim("would carry unsaved edits onto target")
        );
        if !plan.conflicts.is_empty() {
            let conflict_count = format!(
                "{} {}",
                plan.conflicts.len(),
                if plan.conflicts.len() == 1 {
                    "conflict"
                } else {
                    "conflicts"
                },
            );
            let _ = writeln!(out, "would create {}", style.conflict(&conflict_count));
        }
    }
    if let Some(orphaned) = &plan.orphaned {
        let orphan_change_id = orphaned.change_id.render();
        let orphan_change = prefix(&orphan_change_id, CHANGE_PREFIX);
        let orphan_rev = hex_prefix(orphaned.revision.digest(), HEX_PREFIX);
        let styled_change = style.change_id_unique(orphan_change);
        let styled_rev = style.revision_id_unique(&orphan_rev);
        let _ = writeln!(
            out,
            "{} would discard unsaved edits into snapshot {styled_change} ({styled_rev}); recover with 'ord undo' or 'ord restore --from {orphan_change}'",
            style.warning("warning:"),
        );
    }
}

pub(super) fn render_switch_output(
    cmd_name: &'static str,
    plan: &SwitchPlan,
    op: &ObjectId,
    checkout_report: &checkout::CheckoutReport,
    as_json: bool,
    style: Style,
) -> String {
    if as_json {
        return json::success_stream(cmd_name, 256, |w| {
            w.object(|o| {
                o.field_bool("dry_run", false);
                write_switch_target_json(o, plan);
                o.field_str("op_id", &format_object_id(op));
                o.field_u64(
                    "updated",
                    u64::try_from(checkout_report.written.len()).unwrap_or(u64::MAX),
                );
                o.field_u64(
                    "removed",
                    u64::try_from(checkout_report.removed.len()).unwrap_or(u64::MAX),
                );
                write_switch_edits_json(o, plan);
                if let Some(upstream) = &plan.upstream {
                    o.field_str("upstream", &upstream.display);
                }
            });
        });
    }

    let change_id = plan.target_change.id.render();
    let change = style.change_id_unique(prefix(&change_id, CHANGE_PREFIX));
    let rev = style.revision_id_unique(&hex_prefix(plan.target_rev.digest(), HEX_PREFIX));
    let mut out = if plan.edit_in_place {
        format!("editing {change} {rev} in place (HEAD is detached)")
    } else {
        match &plan.next_head {
            LocalHead::Attached(name) if plan.created_branch => match &plan.upstream {
                Some(up) => format!(
                    "switched to new branch {} ({change} {rev}), tracking {}",
                    style.branch_badge(&escape(name)),
                    style.branch_badge(&escape(up.display.as_bytes())),
                ),
                None => format!(
                    "switched to new branch {} ({change} {rev})",
                    style.branch_badge(&escape(name)),
                ),
            },
            LocalHead::Attached(name) => {
                format!(
                    "switched to branch {} ({change} {rev})",
                    style.branch_badge(&escape(name)),
                )
            }
            LocalHead::Detached => {
                format!("HEAD is now detached at {change} {rev}")
            }
        }
    };
    if let Some(subject) = format_target_subject(&plan.target_change.description) {
        out.push_str(": ");
        out.push_str(&subject);
    }
    out.push('\n');
    if plan.carried_edits && !plan.conflicts.is_empty() {
        let conflict_summary = format!(
            "{} conflicted {}",
            plan.conflicts.len(),
            if plan.conflicts.len() == 1 {
                "path"
            } else {
                "paths"
            },
        );
        let _ = writeln!(
            out,
            "{}; run 'ord resolve --list' to inspect",
            style.conflict(&conflict_summary),
        );
    }
    if let Some(orphaned) = &plan.orphaned {
        let orphan_change_id = orphaned.change_id.render();
        let orphan_change = prefix(&orphan_change_id, CHANGE_PREFIX);
        let orphan_rev = hex_prefix(orphaned.revision.digest(), HEX_PREFIX);
        let styled_change = style.change_id_unique(orphan_change);
        let styled_rev = style.revision_id_unique(&orphan_rev);
        let _ = writeln!(
            out,
            "{} discarded unsaved edits were snapshotted in {styled_change} ({styled_rev}); recover with 'ord undo' or 'ord restore --from {orphan_change}'",
            style.warning("warning:"),
        );
    }
    out
}
