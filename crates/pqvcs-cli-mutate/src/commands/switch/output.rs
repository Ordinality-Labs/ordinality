//! Output and dry-run formatting for `ord switch`, `ord next`, and `ord prev`.

use std::fmt::Write as _;

use pqvcs_kernel::hash::ObjectId;

use super::super::log::{hex_prefix, prefix, CHANGE_PREFIX, HEX_PREFIX};
use super::SwitchPlan;
use crate::display::escape;
use crate::head::LocalHead;
use crate::json::{self, Json};
use crate::term::Style;
use crate::wc::checkout;

pub(super) fn head_json(head: &LocalHead) -> Json {
    match head {
        LocalHead::Attached(name) => Json::Object(vec![
            ("state", Json::text("attached")),
            ("branch", Json::text(escape(name))),
        ]),
        LocalHead::Detached => Json::Object(vec![
            ("state", Json::text("detached")),
            ("branch", Json::Null),
        ]),
    }
}

pub(super) fn orphaned_change_id_json(plan: &SwitchPlan) -> Json {
    match &plan.orphaned {
        Some(orphaned) => Json::text(orphaned.change_id.render()),
        None => Json::Null,
    }
}

pub(super) fn orphaned_revision_json(plan: &SwitchPlan) -> Json {
    match &plan.orphaned {
        Some(orphaned) => Json::text(format_object_id(&orphaned.revision)),
        None => Json::Null,
    }
}

pub(super) fn conflicts_json(conflicts: &[Vec<u8>]) -> Json {
    Json::Array(conflicts.iter().map(|p| Json::text(escape(p))).collect())
}

pub(super) fn format_object_id(id: &ObjectId) -> String {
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
        let mut fields = vec![
            ("dry_run", Json::Bool(false)),
            ("head", head_json(&plan.next_head)),
            ("created_branch", Json::Bool(plan.created_branch)),
            ("revision", Json::text(format_object_id(&plan.target_rev))),
            ("change_id", Json::text(plan.target_change.id.render())),
            ("op_id", Json::text(format_object_id(op))),
            (
                "updated",
                Json::Number(u64::try_from(checkout_report.written.len()).unwrap_or(u64::MAX)),
            ),
            (
                "removed",
                Json::Number(u64::try_from(checkout_report.removed.len()).unwrap_or(u64::MAX)),
            ),
            ("carried_edits", Json::Bool(plan.carried_edits)),
            ("orphaned_change_id", orphaned_change_id_json(plan)),
            ("orphaned_revision", orphaned_revision_json(plan)),
            ("conflicts", conflicts_json(&plan.conflicts)),
        ];
        if let Some(upstream) = &plan.upstream {
            fields.push(("upstream", Json::text(upstream.display.clone())));
        }
        return json::success(cmd_name, Json::Object(fields));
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
