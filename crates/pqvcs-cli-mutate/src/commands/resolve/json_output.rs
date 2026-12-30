//! JSON payload formatting helpers for `ord resolve --json` (`pqvcs/resolve/v1`).

use std::path::Path;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{ConflictOrigin, EntryKind};

use crate::json::{self, JsonObject};
use crate::wc::checkout::CheckoutReport;
use crate::wc::conflict;

use super::super::dry_run::{write_wc_diff_fields, DryRunWcDiff};
use super::{ResolutionMode, RESOLVE_JSON_SCHEMA};

pub(super) fn format_list_json(
    rev_id: &ObjectId,
    is_wc: bool,
    items: &[(Vec<u8>, conflict::ConflictSummary, bool)],
) -> String {
    json::success_stream(
        "resolve",
        256usize.saturating_add(items.len().saturating_mul(256)),
        |w| {
            w.object(|obj| {
                obj.field_str("schema", RESOLVE_JSON_SCHEMA);
                obj.field_str("mode", "list");
                obj.field_str("revision", &rev_id.render());
                obj.field_bool("is_working_copy", is_wc);
                obj.field_array("conflicts", |arr| {
                    for (path, summary, modified) in items {
                        arr.object(|item| {
                            write_conflict_summary_fields(item, path, summary, *modified, None);
                        });
                    }
                });
            });
        },
    )
}

pub(super) fn format_extract_json(
    rev_id: &ObjectId,
    is_wc: bool,
    path: &[u8],
    side_label: &str,
    dest: &Path,
    kind: Option<EntryKind>,
) -> String {
    json::success_stream("resolve", 256, |w| {
        w.object(|obj| {
            obj.field_str("schema", RESOLVE_JSON_SCHEMA);
            obj.field_str("mode", "extract");
            obj.field_str("revision", &rev_id.render());
            obj.field_bool("is_working_copy", is_wc);
            obj.field_str("path", &String::from_utf8_lossy(path));
            obj.field_str("side", side_label);
            obj.field_str("destination", &dest.to_string_lossy());
            obj.field_str("kind", entry_kind_label(kind));
        });
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn format_apply_json(
    mode: ResolutionMode,
    pre_rev_id: &ObjectId,
    is_wc: bool,
    op_id: &ObjectId,
    resolved_id: &ObjectId,
    created: &[ObjectId],
    resolved_details: &[(Vec<u8>, String)],
    auto_resolved: &[Vec<u8>],
    checkout_report: Option<&CheckoutReport>,
) -> String {
    let mode_str = match mode {
        ResolutionMode::Take(_) => "take",
        ResolutionMode::MarkResolved { .. } => "mark_resolved",
    };
    json::success_stream(
        "resolve",
        384usize.saturating_add(resolved_details.len().saturating_mul(96)),
        |w| {
            w.object(|obj| {
                obj.field_str("schema", RESOLVE_JSON_SCHEMA);
                obj.field_str("mode", mode_str);
                obj.field_bool("dry_run", false);
                obj.field_str("revision", &pre_rev_id.render());
                obj.field_bool("is_working_copy", is_wc);
                obj.field_str("op_id", &op_id.render());
                obj.field_str("resolved_revision", &resolved_id.render());
                obj.field_array("created_revisions", |arr| {
                    for rev in created {
                        arr.str(&rev.render());
                    }
                });
                obj.field_array("resolved", |arr| {
                    for (path, how) in resolved_details {
                        arr.object(|item| {
                            item.field_str("path", &String::from_utf8_lossy(path));
                            item.field_str("action", how);
                        });
                    }
                });
                obj.field_array("auto_resolved", |arr| {
                    for path in auto_resolved {
                        arr.str(&String::from_utf8_lossy(path));
                    }
                });
                match checkout_report {
                    Some(report) => obj.field_object("checkout", |co| {
                        co.field_u64("written", report.written.len() as u64);
                        co.field_u64("removed", report.removed.len() as u64);
                        co.field_u64("rescued", report.rescued.len() as u64);
                        co.field_u64("unmaterialized", report.unmaterialized.len() as u64);
                        co.field_u64("pending", report.pending.len() as u64);
                    }),
                    None => obj.field_null("checkout"),
                }
            });
        },
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn format_apply_dry_run_json(
    mode: ResolutionMode,
    pre_rev_id: &ObjectId,
    is_wc: bool,
    resolved_id: &ObjectId,
    created: &[ObjectId],
    replayed_descendants: usize,
    replay_conflicts: &[(ObjectId, Vec<Vec<u8>>)],
    resolved_details: &[(Vec<u8>, String)],
    auto_resolved: &[Vec<u8>],
    wc_diff: &DryRunWcDiff,
) -> String {
    let mode_str = match mode {
        ResolutionMode::Take(_) => "take",
        ResolutionMode::MarkResolved { .. } => "mark_resolved",
    };
    json::success_stream(
        "resolve",
        512usize.saturating_add(resolved_details.len().saturating_mul(96)),
        |w| {
            w.object(|obj| {
                obj.field_str("schema", RESOLVE_JSON_SCHEMA);
                obj.field_str("mode", mode_str);
                obj.field_bool("dry_run", true);
                obj.field_str("revision", &pre_rev_id.render());
                obj.field_bool("is_working_copy", is_wc);
                obj.field_null("op_id");
                obj.field_str("resolved_revision", &resolved_id.render());
                obj.field_array("created_revisions", |arr| {
                    for rev in created {
                        arr.str(&rev.render());
                    }
                });
                obj.field_u64("replayed_descendants", replayed_descendants as u64);
                obj.field_array("replay_conflicts", |arr| {
                    for (rev, paths) in replay_conflicts {
                        arr.object(|c| {
                            c.field_str("revision", &rev.render());
                            c.field_array("paths", |p_arr| {
                                for p in paths {
                                    p_arr.str(&String::from_utf8_lossy(p));
                                }
                            });
                        });
                    }
                });
                obj.field_array("resolved", |arr| {
                    for (path, how) in resolved_details {
                        arr.object(|item| {
                            item.field_str("path", &String::from_utf8_lossy(path));
                            item.field_str("action", how);
                        });
                    }
                });
                obj.field_array("auto_resolved", |arr| {
                    for path in auto_resolved {
                        arr.str(&String::from_utf8_lossy(path));
                    }
                });
                write_wc_diff_fields(obj, wc_diff);
            });
        },
    )
}

pub(super) fn conflict_origin_str(origin: ConflictOrigin) -> &'static str {
    match origin {
        ConflictOrigin::UndoRun => "undo_run",
        ConflictOrigin::Merge => "merge",
        ConflictOrigin::Rebase => "rebase",
    }
}

pub(super) fn write_conflict_summary_fields(
    obj: &mut JsonObject<'_>,
    path: &[u8],
    summary: &conflict::ConflictSummary,
    modified: bool,
    preview: Option<&str>,
) {
    obj.field_str("path", &String::from_utf8_lossy(path));
    obj.field_str("kind", summary.kind.as_str());
    obj.field_str("origin", conflict_origin_str(summary.origin));
    obj.field_bool("multi_sided", summary.is_multi_sided());
    obj.field_bool("modified_on_disk", modified);
    match summary.hunk_count {
        Some(n) => obj.field_u64("hunk_count", n as u64),
        None => obj.field_null("hunk_count"),
    }
    obj.field_array("sides", |arr| {
        if summary.is_multi_sided() {
            for (idx, side) in summary.adds.iter().enumerate() {
                let label = format!("side {}", idx.saturating_add(1));
                arr.object(|s| write_side_summary_fields(s, "add", &label, side));
            }
            for (idx, base) in summary.bases.iter().enumerate() {
                let label = format!("base {}", idx.saturating_add(1));
                arr.object(|s| write_side_summary_fields(s, "base", &label, base));
            }
        } else {
            let (cur_label, base_label, oth_label) = conflict::side_labels(summary.origin);
            arr.object(|s| write_side_summary_fields(s, "add", cur_label, &summary.current));
            arr.object(|s| write_side_summary_fields(s, "base", base_label, &summary.after));
            arr.object(|s| write_side_summary_fields(s, "add", oth_label, &summary.before));
        }
    });
    if let Some(preview_text) = preview {
        obj.field_str("preview", preview_text);
    }
}

fn write_side_summary_fields(
    obj: &mut JsonObject<'_>,
    role: &str,
    label: &str,
    side: &conflict::SideSummary,
) {
    obj.field_str("role", role);
    obj.field_str("label", label);
    obj.field_str("kind", side.kind_name);
    match &side.detail {
        Some(detail) => obj.field_str("detail", detail),
        None => obj.field_null("detail"),
    }
}

fn entry_kind_label(kind: Option<EntryKind>) -> &'static str {
    match kind {
        None => "absent",
        Some(EntryKind::File) => "file",
        Some(EntryKind::Executable) => "executable",
        Some(EntryKind::Symlink) => "symlink",
        Some(EntryKind::Directory) => "directory",
        Some(EntryKind::Submodule) => "submodule",
        Some(EntryKind::Conflict) => "conflict",
    }
}
