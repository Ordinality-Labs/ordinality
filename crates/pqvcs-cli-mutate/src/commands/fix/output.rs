//! Human-readable and `ordinality.cli.v1` JSON (`pqvcs/fix/v1`) output
//! formatters for `ord fix`.

use std::fmt::Write as _;

use pqvcs_kernel::hash::ObjectId;

use super::super::integrate::{format_conflict_summary, format_dry_run_conflicts, rev_prefix};
use super::super::reshape::change_prefix;
use super::super::save::write_stdout;
use super::super::RunContext;
use super::{FixReport, RewrittenRole, FIX_JSON_SCHEMA};
use crate::display::{escape, utf8_or_escape};
use crate::error::CliError;
use crate::json;
use crate::term::Style;

pub(super) fn emit_fix_output(
    ctx: &RunContext,
    op_id: Option<&ObjectId>,
    report: &FixReport,
) -> Result<(), CliError> {
    if ctx.is_json() {
        return emit_fix_json(ctx, op_id, report);
    }
    let out = render_fix_human(report, ctx.presentation().style());
    if report.dry_run {
        write_stdout(ctx, &out)
    } else {
        ctx.print_human(&out)
    }
}

fn render_fix_human(report: &FixReport, style: Style) -> String {
    let mut out = String::new();
    let formatted_revs = report
        .rewritten_revisions
        .iter()
        .filter(|r| r.role == RewrittenRole::Formatted)
        .count();
    let replayed_descendants = report
        .rewritten_revisions
        .iter()
        .filter(|r| r.role == RewrittenRole::Descendant)
        .count();
    let formatted_files: usize = report
        .rewritten_revisions
        .iter()
        .map(|r| r.formatted_files.len())
        .sum();

    if report.rewritten_revisions.is_empty() {
        out.push_str("nothing to fix\n");
    } else {
        let verb = if report.dry_run {
            style.header("would fix")
        } else {
            style.ok("fixed")
        };
        let _ = writeln!(
            out,
            "{verb} {formatted_files} {} across {formatted_revs} {}",
            if formatted_files == 1 {
                "file"
            } else {
                "files"
            },
            if formatted_revs == 1 {
                "revision"
            } else {
                "revisions"
            },
        );
        for rev in &report.rewritten_revisions {
            if rev.role != RewrittenRole::Formatted {
                continue;
            }
            let _ = writeln!(
                out,
                "  {} ({}):",
                style.change_id_unique(&change_prefix(&rev.change_id)),
                style.revision_id_unique(&rev_prefix(&rev.old_revision)),
            );
            for file in &rev.formatted_files {
                let _ = writeln!(
                    out,
                    "    {} [{}]",
                    style.path(&escape(&file.path)),
                    file.tools.join(", "),
                );
            }
        }
        if replayed_descendants > 0 {
            let line = format!(
                "{} {} {}",
                if report.dry_run {
                    "would replay"
                } else {
                    "replayed"
                },
                replayed_descendants,
                if replayed_descendants == 1 {
                    "descendant"
                } else {
                    "descendants"
                }
            );
            let _ = writeln!(out, "{}", style.dim(&line));
        }
    }

    if !report.errors.is_empty() {
        let _ = writeln!(
            out,
            "{} {} formatter {} (left unchanged):",
            style.warning("warning:"),
            report.errors.len(),
            if report.errors.len() == 1 {
                "error"
            } else {
                "errors"
            }
        );
        for err in &report.errors {
            let status_desc = match err.exit_code {
                Some(code) => format!("exit {code}"),
                None => "failed".to_owned(),
            };
            let _ = writeln!(
                out,
                "  {} ({}) {} [{} {}]: {}",
                change_prefix(&err.change_id),
                rev_prefix(&err.revision),
                escape(&err.path),
                err.tool,
                status_desc,
                escape(err.stderr.as_bytes()),
            );
        }
    }

    if !report.conflicted_revs.is_empty() {
        if report.dry_run {
            out.push_str(&format_dry_run_conflicts(&report.conflicted_revs, style));
        } else {
            out.push_str(&format_conflict_summary(
                &report.conflicted_revs,
                &report.working_copy_rev,
                style,
            ));
        }
    }

    out
}

fn emit_fix_json(
    ctx: &RunContext,
    op_id: Option<&ObjectId>,
    report: &FixReport,
) -> Result<(), CliError> {
    let op_str = op_id.map(ObjectId::render);
    let noop = report.rewritten_revisions.is_empty();
    let formatted_file_count: u64 = report
        .rewritten_revisions
        .iter()
        .map(|r| r.formatted_files.len() as u64)
        .sum();

    json::print_success_stream(ctx, "fix", |w| {
        w.object(|obj| {
            obj.field_str("schema", FIX_JSON_SCHEMA);
            obj.field_bool("dry_run", report.dry_run);
            obj.field_bool("noop", noop);
            match op_str.as_deref() {
                Some(op) => obj.field_str("op_id", op),
                None => obj.field_null("op_id"),
            }
            obj.field_array("tools_used", |arr| {
                for tool in &report.tools_used {
                    arr.str(tool);
                }
            });
            obj.field_u64("cache_hits", report.cache_hits);
            obj.field_u64("tool_invocations", report.tool_invocations);
            obj.field_u64("formatted_file_count", formatted_file_count);
            obj.field_u64("rewritten_count", report.rewritten_revisions.len() as u64);
            obj.field_u64("error_count", report.errors.len() as u64);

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
                        item.field_array("formatted_files", |f_arr| {
                            for file in &rev.formatted_files {
                                f_arr.object(|f_obj| {
                                    f_obj.field_str("path", &utf8_or_escape(&file.path));
                                    f_obj.field_array("tools", |t_arr| {
                                        for t in &file.tools {
                                            t_arr.str(t);
                                        }
                                    });
                                });
                            }
                        });
                    });
                }
            });

            obj.field_array("errors", |arr| {
                for err in &report.errors {
                    arr.object(|item| {
                        item.field_str("revision", &err.revision.render());
                        item.field_str("change_id", &err.change_id.render());
                        item.field_str("path", &utf8_or_escape(&err.path));
                        item.field_str("tool", &err.tool);
                        match err.exit_code {
                            Some(code) => item.field_i64("exit_code", i64::from(code)),
                            None => item.field_null("exit_code"),
                        }
                        item.field_str("stderr", &err.stderr);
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
