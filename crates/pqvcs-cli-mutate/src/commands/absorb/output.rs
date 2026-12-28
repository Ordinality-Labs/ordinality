//! Human-readable and `ordinality.cli.v1` JSON (`pqvcs/absorb/v1`) output
//! formatters for `ord absorb`.

use std::collections::HashSet;
use std::fmt::Write as _;

use pqvcs_kernel::hash::ObjectId;

use super::super::integrate::{format_conflict_summary, format_dry_run_conflicts, rev_prefix};
use super::super::reshape::change_prefix;
use super::super::save::write_stdout;
use super::super::RunContext;
use super::{AbsorbReport, ABSORB_JSON_SCHEMA};
use crate::display::{escape, utf8_or_escape};
use crate::error::CliError;
use crate::json;
use crate::term::Style;

pub(super) fn emit_absorb_output(
    ctx: &RunContext,
    op_id: Option<&ObjectId>,
    report: &AbsorbReport,
) -> Result<(), CliError> {
    if ctx.is_json() {
        return emit_absorb_json(ctx, op_id, report);
    }
    let out = render_absorb_human(report, ctx.presentation().style());
    if report.dry_run {
        write_stdout(ctx, &out)
    } else {
        ctx.print_human(&out)
    }
}

fn render_absorb_human(report: &AbsorbReport, style: Style) -> String {
    let mut out = String::new();
    let absorbed_count = report.absorbed_hunks.len();
    let skipped_count = report.skipped_hunks.len();

    if absorbed_count == 0 {
        if skipped_count == 0 {
            let _ = writeln!(out, "{}", style.dim("nothing to absorb"));
            return out;
        }
        let notice = format!(
            "nothing to absorb ({skipped_count} {} skipped):",
            if skipped_count == 1 { "hunk" } else { "hunks" },
        );
        let _ = writeln!(out, "{}", style.dim(&notice));
    } else {
        let target_count: usize = report
            .absorbed_hunks
            .iter()
            .map(|h| &h.target_revision)
            .collect::<HashSet<_>>()
            .len();
        let rewritten_count = report.rewritten_revisions.len();
        let verb = if report.dry_run {
            "would absorb"
        } else {
            "absorbed"
        };
        let styled_verb = if !report.conflicted_revs.is_empty() {
            style.warning(verb)
        } else if report.dry_run {
            style.header(verb)
        } else {
            style.ok(verb)
        };
        let rewritten_note = format!(
            "({rewritten_count} {} rewritten)",
            if rewritten_count == 1 {
                "revision"
            } else {
                "revisions"
            },
        );
        let _ = writeln!(
            out,
            "{styled_verb} {absorbed_count} {} into {target_count} {} {}:",
            if absorbed_count == 1 { "hunk" } else { "hunks" },
            if target_count == 1 {
                "revision"
            } else {
                "revisions"
            },
            style.dim(&rewritten_note),
        );
        for hunk in &report.absorbed_hunks {
            let _ = writeln!(
                out,
                "  {} {} -> {} ({})",
                style.path(&escape(&hunk.path)),
                style.dim(&hunk.header),
                style.change_id_unique(&change_prefix(&hunk.target_change_id)),
                style.revision_id_unique(&rev_prefix(&hunk.target_revision)),
            );
        }
    }

    if skipped_count > 0 {
        if absorbed_count > 0 {
            let _ = writeln!(
                out,
                "{} {skipped_count} {}:",
                style.warning("skipped"),
                if skipped_count == 1 { "hunk" } else { "hunks" },
            );
        }
        for skipped in &report.skipped_hunks {
            let path = style.path(&escape(&skipped.path));
            let reason_detail = format!("{} ({})", skipped.reason.code(), skipped.detail);
            match &skipped.header {
                Some(header) => {
                    let _ = writeln!(
                        out,
                        "  {} {}: {}",
                        path,
                        style.dim(header),
                        style.dim(&reason_detail),
                    );
                }
                None => {
                    let _ = writeln!(out, "  {}: {}", path, style.dim(&reason_detail));
                }
            }
        }
    }

    if !report.conflicted_revs.is_empty() {
        if report.dry_run {
            out.push_str(&format_dry_run_conflicts(&report.conflicted_revs, style));
        } else {
            out.push_str(&format_conflict_summary(
                &report.conflicted_revs,
                &report.source_revision,
                style,
            ));
        }
    }

    out
}

fn emit_absorb_json(
    ctx: &RunContext,
    op_id: Option<&ObjectId>,
    report: &AbsorbReport,
) -> Result<(), CliError> {
    let op_str = op_id.map(ObjectId::render);
    let source_rev_str = report.source_revision.render();
    let source_change_str = report.source_change_id.render();
    let noop = report.absorbed_hunks.is_empty();

    json::print_success_stream(ctx, "absorb", |w| {
        w.object(|obj| {
            obj.field_str("schema", ABSORB_JSON_SCHEMA);
            obj.field_bool("dry_run", report.dry_run);
            obj.field_bool("noop", noop);
            match op_str.as_deref() {
                Some(op) => obj.field_str("op_id", op),
                None => obj.field_null("op_id"),
            }
            obj.field_str("source_revision", &source_rev_str);
            obj.field_str("source_change_id", &source_change_str);
            obj.field_u64("absorbed_hunk_count", report.absorbed_hunks.len() as u64);
            obj.field_u64("skipped_hunk_count", report.skipped_hunks.len() as u64);
            obj.field_u64("rewritten_count", report.rewritten_revisions.len() as u64);

            obj.field_array("absorbed_hunks", |arr| {
                for hunk in &report.absorbed_hunks {
                    arr.object(|item| {
                        item.field_str("path", &utf8_or_escape(&hunk.path));
                        item.field_str("header", &hunk.header);
                        item.field_u64("old_start", hunk.old_start as u64);
                        item.field_u64("old_count", hunk.old_count as u64);
                        item.field_u64("new_start", hunk.new_start as u64);
                        item.field_u64("new_count", hunk.new_count as u64);
                        item.field_str("target_revision", &hunk.target_revision.render());
                        item.field_str("target_change_id", &hunk.target_change_id.render());
                        if report.dry_run {
                            item.field_null("new_target_revision");
                        } else if let Some(new_rev) = &hunk.new_target_revision {
                            item.field_str("new_target_revision", &new_rev.render());
                        } else {
                            item.field_null("new_target_revision");
                        }
                    });
                }
            });

            obj.field_array("rewritten_revisions", |arr| {
                for rev in &report.rewritten_revisions {
                    arr.object(|item| {
                        item.field_str("change_id", &rev.change_id.render());
                        item.field_str("old_revision", &rev.old_revision.render());
                        if report.dry_run {
                            item.field_null("new_revision");
                        } else {
                            item.field_str("new_revision", &rev.new_revision.render());
                        }
                        item.field_str("role", rev.role.as_str());
                    });
                }
            });

            obj.field_array("skipped_hunks", |arr| {
                for skipped in &report.skipped_hunks {
                    arr.object(|item| {
                        item.field_str("path", &utf8_or_escape(&skipped.path));
                        match skipped.header.as_deref() {
                            Some(h) => item.field_str("header", h),
                            None => item.field_null("header"),
                        }
                        match skipped.old_start {
                            Some(v) => item.field_u64("old_start", v as u64),
                            None => item.field_null("old_start"),
                        }
                        match skipped.old_count {
                            Some(v) => item.field_u64("old_count", v as u64),
                            None => item.field_null("old_count"),
                        }
                        match skipped.new_start {
                            Some(v) => item.field_u64("new_start", v as u64),
                            None => item.field_null("new_start"),
                        }
                        match skipped.new_count {
                            Some(v) => item.field_u64("new_count", v as u64),
                            None => item.field_null("new_count"),
                        }
                        item.field_str("reason", skipped.reason.code());
                        item.field_str("detail", &skipped.detail);
                    });
                }
            });

            obj.field_array("conflicts", |arr| {
                for (rev_id, paths) in &report.conflicted_revs {
                    arr.object(|item| {
                        if report.dry_run {
                            item.field_null("revision");
                        } else {
                            item.field_str("revision", &rev_id.render());
                        }
                        item.field_array("paths", |p_arr| {
                            for path in paths {
                                p_arr.str(&utf8_or_escape(path));
                            }
                        });
                    });
                }
            });
        });
    })
}

#[cfg(test)]
mod tests;
