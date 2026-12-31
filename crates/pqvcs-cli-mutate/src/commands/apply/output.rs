//! Human and JSON output rendering for `ord apply`.

use std::fmt::Write as _;

use super::scope::ApplyScope;
use super::{ApplyArgs, ApplyPlan, FileOutcome, FileOutcomeStatus};
use crate::commands::save::write_stdout;
use crate::commands::RunContext;
use crate::display::{escape, escape_cow};
use crate::error::CliError;
use crate::json::{self, JsonObject, JsonSink};
use crate::term::Style;

pub(super) struct ApplyJsonData<'a> {
    pub(super) mode: &'a str,
    pub(super) saved: bool,
    pub(super) op_id: Option<&'a str>,
    pub(super) change_id: Option<&'a str>,
    pub(super) hunks_applied: usize,
    pub(super) hunks_conflicted: usize,
    pub(super) files: &'a [FileOutcome],
    pub(super) conflicts: &'a [Vec<u8>],
}

impl<'a> ApplyJsonData<'a> {
    pub(super) fn from_plan(
        mode: &'a str,
        saved: bool,
        plan: &'a ApplyPlan,
        op_id: Option<&'a str>,
        change_id: Option<&'a str>,
    ) -> Self {
        Self {
            mode,
            saved,
            op_id,
            change_id,
            hunks_applied: plan.hunks_applied,
            hunks_conflicted: plan.hunks_conflicted,
            files: &plan.files,
            conflicts: &plan.conflicts,
        }
    }
}

pub(super) fn write_empty_apply_output(
    args: &ApplyArgs,
    ctx: &RunContext,
    scope: &ApplyScope,
) -> Result<(), CliError> {
    if ctx.is_json() {
        let data = ApplyJsonData {
            mode: "apply",
            saved: false,
            op_id: None,
            change_id: None,
            hunks_applied: 0,
            hunks_conflicted: 0,
            files: &[],
            conflicts: &[],
        };
        json::print_success_stream(ctx, "apply", |w| {
            w.object(|obj| {
                write_apply_json(obj, &data, args, scope);
            });
        })
    } else {
        let style = ctx.presentation().style();
        let output = format!("{} patch to 0 files\n", style.ok("applied"));
        write_stdout(ctx, &output)
    }
}

fn style_file_status(status: FileOutcomeStatus, style: Style) -> String {
    let label = status.as_str();
    match status {
        FileOutcomeStatus::Created => style.added(label),
        FileOutcomeStatus::Modified => style.modified(label),
        FileOutcomeStatus::Deleted => style.deleted(label),
        FileOutcomeStatus::Renamed | FileOutcomeStatus::Copied => style.kind_changed(label),
        FileOutcomeStatus::Conflicted => style.conflict(label),
    }
}

pub(super) fn render_apply_human(
    verb: &str,
    args: &ApplyArgs,
    plan: &ApplyPlan,
    saved_change_id: Option<&str>,
    style: Style,
) -> String {
    let mut out = String::new();
    let count = plan.files.len();
    let noun = if count == 1 { "file" } else { "files" };
    let styled_verb = if !plan.conflicts.is_empty() {
        style.warning(verb)
    } else if verb == "would apply" {
        style.header(verb)
    } else {
        style.ok(verb)
    };
    if let Some(change_id) = saved_change_id {
        let _ = writeln!(
            out,
            "{styled_verb} patch to {count} {noun} (saved {})",
            style.change_id_unique(change_id)
        );
    } else if args.save {
        let _ = writeln!(
            out,
            "{styled_verb} patch to {count} {noun} {}",
            style.dim("(with --save)")
        );
    } else {
        let _ = writeln!(out, "{styled_verb} patch to {count} {noun}");
    }
    for file in &plan.files {
        let label = match &file.old_path {
            Some(old) => format!(
                "{} -> {}",
                style.path(&escape(old)),
                style.path(&escape(&file.path))
            ),
            None => style.path(&escape(&file.path)),
        };
        let status = style_file_status(file.status, style);
        if file.binary {
            let _ = writeln!(out, "  {status} {label} {}", style.dim("(binary)"));
        } else {
            let detail = format!(
                "({} {})",
                file.hunks,
                if file.hunks == 1 { "hunk" } else { "hunks" }
            );
            let _ = writeln!(out, "  {status} {label} {}", style.dim(&detail));
        }
    }
    if !plan.conflicts.is_empty() {
        let _ = writeln!(
            out,
            "{} {}",
            style.conflict(&format!("conflicts ({}) recorded;", plan.conflicts.len())),
            style.dim("run 'ord resolve --list' to inspect and resolve:")
        );
        for path in &plan.conflicts {
            let _ = writeln!(
                out,
                "  {} {}",
                style.conflict("conflict"),
                style.path(&escape(path))
            );
        }
    }
    out
}

pub(super) fn write_apply_json<S: JsonSink>(
    w: &mut JsonObject<'_, S>,
    data: &ApplyJsonData<'_>,
    args: &ApplyArgs,
    scope: &ApplyScope,
) {
    w.field_str("mode", data.mode);
    w.field_bool("saved", data.saved);
    w.field_bool("three_way", args.three_way);
    w.field_bool("reverse", args.reverse);
    w.field_u64("strip", args.strip as u64);
    if let Some(ref directory) = scope.directory {
        w.field_str("directory", &escape_cow(directory));
    }
    if !scope.include.is_empty() {
        w.field_array("include", |arr| {
            for pat in &scope.include {
                arr.str(pat);
            }
        });
    }
    if !scope.exclude.is_empty() {
        w.field_array("exclude", |arr| {
            for pat in &scope.exclude {
                arr.str(pat);
            }
        });
    }
    w.field_opt_str("op_id", data.op_id);
    w.field_opt_str("change_id", data.change_id);
    w.field_u64("hunks_applied", data.hunks_applied as u64);
    w.field_u64("hunks_conflicted", data.hunks_conflicted as u64);
    w.field_array("files", |arr| {
        for file in data.files {
            arr.object(|obj| {
                obj.field_str("path", &escape_cow(&file.path));
                obj.field_str("status", file.status.as_str());
                obj.field_u64("hunks", file.hunks as u64);
                if let Some(ref old_path) = file.old_path {
                    obj.field_str("old_path", &escape_cow(old_path));
                }
                if file.binary {
                    obj.field_bool("binary", true);
                }
            });
        }
    });
    if scope.has_filters() {
        w.field_array("skipped_files", |arr| {
            for path in &scope.skipped_files {
                arr.str(&escape_cow(path));
            }
        });
    }
    w.field_array("conflicts", |arr| {
        for path in data.conflicts {
            arr.str(&escape_cow(path));
        }
    });
}

pub(super) fn render_apply_json(
    data: &ApplyJsonData<'_>,
    args: &ApplyArgs,
    scope: &ApplyScope,
) -> String {
    json::success_stream("apply", 512, |w| {
        w.object(|obj| {
            write_apply_json(obj, data, args, scope);
        });
    })
}
