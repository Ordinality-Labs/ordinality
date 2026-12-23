//! Human-readable and structured JSON rendering for `ord absorb`.

use std::borrow::Cow;
use std::collections::HashSet;
use std::fmt::Write as _;
use std::ops::Range;

use pqvcs_kernel::hash::ObjectId;

use super::AbsorbPlan;
use crate::commands::integrate::{format_conflict_summary, format_dry_run_conflicts, rev_prefix};
use crate::display::escape;
use crate::json;

fn format_line_span(old_range: Option<&Range<usize>>, new_range: Option<&Range<usize>>) -> String {
    match (old_range, new_range) {
        (Some(old), Some(new)) => {
            if old.is_empty() {
                format!(
                    "insert at line {}, +{}",
                    old.start.saturating_add(1),
                    new.end.saturating_sub(new.start)
                )
            } else {
                let start = old.start.saturating_add(1);
                let end = old.end;
                if start == end {
                    format!("line {start}")
                } else {
                    format!("lines {start}-{end}")
                }
            }
        }
        _ => String::new(),
    }
}

pub(super) fn render_text(plan: &AbsorbPlan, dry_run: bool, wc_diff: Option<&str>) -> String {
    if plan.absorbed_hunks.is_empty() && plan.skipped_hunks.is_empty() {
        return "nothing to absorb\n".to_owned();
    }

    let mut out = String::new();
    let absorbed_count = plan.absorbed_hunks.len();
    let unique_targets: HashSet<&ObjectId> =
        plan.absorbed_hunks.iter().map(|h| &h.target_rev).collect();
    let target_count = unique_targets.len();
    let rewritten_count = plan.rewritten_revisions.len();

    if absorbed_count == 0 {
        if dry_run {
            let _ = writeln!(out, "would absorb 0 hunks");
        } else {
            let _ = writeln!(out, "nothing absorbed");
        }
    } else if dry_run {
        let _ = writeln!(
            out,
            "would absorb {absorbed_count} {} into {target_count} {} (would rewrite {rewritten_count} {})",
            plural(absorbed_count, "hunk", "hunks"),
            plural(target_count, "revision", "revisions"),
            plural(rewritten_count, "revision", "revisions"),
        );
    } else {
        let _ = writeln!(
            out,
            "absorbed {absorbed_count} {} into {target_count} {} (rewrote {rewritten_count} {})",
            plural(absorbed_count, "hunk", "hunks"),
            plural(target_count, "revision", "revisions"),
            plural(rewritten_count, "revision", "revisions"),
        );
    }

    for hunk in &plan.absorbed_hunks {
        let span = format_line_span(Some(&hunk.old_range), Some(&hunk.new_range));
        let target_short = rev_prefix(&hunk.target_rev);
        let change_short: String = hunk.target_change_id.chars().take(12).collect();
        let _ = writeln!(
            out,
            "  {} ({span}) -> {target_short} ({change_short})",
            escape(&hunk.path)
        );
    }

    if !plan.skipped_hunks.is_empty() {
        let skipped_count = plan.skipped_hunks.len();
        let from_short = rev_prefix(&plan.from_rev);
        let verb = if dry_run { "would skip" } else { "skipped" };
        let _ = writeln!(
            out,
            "{verb} {skipped_count} {} (left in {from_short}):",
            plural(skipped_count, "hunk", "hunks"),
        );
        for hunk in &plan.skipped_hunks {
            let span = format_line_span(hunk.old_range.as_ref(), hunk.new_range.as_ref());
            if span.is_empty() {
                let _ = writeln!(out, "  {}: {}", escape(&hunk.path), hunk.reason.detail());
            } else {
                let _ = writeln!(
                    out,
                    "  {} ({span}): {}",
                    escape(&hunk.path),
                    hunk.reason.detail()
                );
            }
        }
    }

    if !plan.conflicted_revs.is_empty() {
        if dry_run {
            out.push_str(&format_dry_run_conflicts(&plan.conflicted_revs));
        } else {
            out.push_str(&format_conflict_summary(
                &plan.conflicted_revs,
                &plan.next_view.working_copy,
            ));
        }
    }

    if let Some(diff_text) = wc_diff {
        out.push_str(diff_text);
    }

    out
}

pub(super) fn render_json(plan: &AbsorbPlan, dry_run: bool, op_id: Option<&ObjectId>) -> String {
    let from_hex = hex::encode(plan.from_rev.digest());
    let op_hex = op_id.map(|id| hex::encode(id.digest()));
    let capacity = 512usize
        .saturating_add(plan.absorbed_hunks.len().saturating_mul(256))
        .saturating_add(plan.skipped_hunks.len().saturating_mul(200))
        .saturating_add(plan.rewritten_revisions.len().saturating_mul(256));

    json::success_stream("absorb", capacity, |w| {
        w.object(|data| {
            data.field_bool("dry_run", dry_run);
            data.field_str("from_revision", &from_hex);
            if let Some(op) = &op_hex {
                data.field_str("operation_id", op);
            } else {
                data.field_null("operation_id");
            }

            data.field_array("absorbed_hunks", |arr| {
                for h in &plan.absorbed_hunks {
                    let path_str = bytes_to_json_str(&h.path);
                    let target_hex = hex::encode(h.target_rev.digest());
                    let (old_start, old_count) = range_to_json_coords(&h.old_range);
                    let (new_start, new_count) = range_to_json_coords(&h.new_range);
                    arr.object(|obj| {
                        obj.field_str("path", &path_str);
                        obj.field_u64("old_start", old_start);
                        obj.field_u64("old_count", old_count);
                        obj.field_u64("new_start", new_start);
                        obj.field_u64("new_count", new_count);
                        obj.field_str("target_revision", &target_hex);
                        obj.field_str("target_change_id", &h.target_change_id);
                        if let Some(rewritten_id) = &h.rewritten_target_rev {
                            let rewritten_hex = hex::encode(rewritten_id.digest());
                            obj.field_str("rewritten_target_revision", &rewritten_hex);
                        } else {
                            obj.field_null("rewritten_target_revision");
                        }
                    });
                }
            });

            data.field_array("skipped_hunks", |arr| {
                for h in &plan.skipped_hunks {
                    let path_str = bytes_to_json_str(&h.path);
                    arr.object(|obj| {
                        obj.field_str("path", &path_str);
                        if let Some(old_range) = &h.old_range {
                            let (start, count) = range_to_json_coords(old_range);
                            obj.field_u64("old_start", start);
                            obj.field_u64("old_count", count);
                        } else {
                            obj.field_null("old_start");
                            obj.field_null("old_count");
                        }
                        if let Some(new_range) = &h.new_range {
                            let (start, count) = range_to_json_coords(new_range);
                            obj.field_u64("new_start", start);
                            obj.field_u64("new_count", count);
                        } else {
                            obj.field_null("new_start");
                            obj.field_null("new_count");
                        }
                        obj.field_str("reason", h.reason.code());
                        obj.field_str("detail", h.reason.detail());
                    });
                }
            });

            data.field_array("rewritten_revisions", |arr| {
                for r in &plan.rewritten_revisions {
                    let old_hex = hex::encode(r.old_rev.digest());
                    let new_hex = hex::encode(r.new_rev.digest());
                    let desc = bytes_to_json_str(&r.description);
                    arr.object(|obj| {
                        obj.field_str("old_revision", &old_hex);
                        obj.field_str("new_revision", &new_hex);
                        obj.field_str("change_id", &r.change_id);
                        obj.field_str("description", &desc);
                    });
                }
            });

            data.field_array("conflicts", |arr| {
                for (rev, paths) in &plan.conflicted_revs {
                    let rev_hex = hex::encode(rev.digest());
                    arr.object(|obj| {
                        obj.field_str("revision", &rev_hex);
                        obj.field_array("paths", |parr| {
                            for p in paths {
                                let p_str = bytes_to_json_str(p);
                                parr.str(&p_str);
                            }
                        });
                    });
                }
            });
        });
    })
}

fn range_to_json_coords(range: &Range<usize>) -> (u64, u64) {
    let count = range.end.saturating_sub(range.start);
    let start = if count > 0 {
        range.start.saturating_add(1)
    } else {
        range.start
    };
    (
        u64::try_from(start).unwrap_or(0),
        u64::try_from(count).unwrap_or(0),
    )
}

const fn plural<'a>(count: usize, singular: &'a str, plural_word: &'a str) -> &'a str {
    if count == 1 {
        singular
    } else {
        plural_word
    }
}

fn bytes_to_json_str(bytes: &[u8]) -> Cow<'_, str> {
    match std::str::from_utf8(bytes) {
        Ok(text) => Cow::Borrowed(text),
        Err(_) => Cow::Owned(escape(bytes)),
    }
}
