//! JSON payload formatting helpers for `ord resolve --json` (`pqvcs/resolve/v1`).

use std::path::Path;

use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{ConflictOrigin, EntryKind};

use crate::json::{self, JsonObject};
use crate::wc::checkout::CheckoutReport;
use crate::wc::conflict;
use pqvcs_cli_core::wc::conflict::hunks::ParsedConflictHunk;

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
                            write_conflict_summary_fields(
                                item, path, summary, *modified, None, None,
                            );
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

#[allow(clippy::too_many_arguments)]
pub(super) fn format_hunk_apply_json(
    dry_run: bool,
    rev_id: &ObjectId,
    path: &[u8],
    action: &str,
    hunk_index: usize,
    remaining_hunks: usize,
    ready_to_mark_resolved: bool,
) -> String {
    json::success_stream("resolve", 384, |w| {
        w.object(|obj| {
            obj.field_str("schema", RESOLVE_JSON_SCHEMA);
            obj.field_str("mode", "take");
            obj.field_bool("dry_run", dry_run);
            obj.field_str("revision", &rev_id.render());
            obj.field_bool("is_working_copy", true);
            obj.field_null("op_id");
            obj.field_str("resolved_revision", &rev_id.render());
            obj.field_array("created_revisions", |_| {});
            obj.field_u64("hunk", hunk_index as u64);
            obj.field_u64("remaining_hunks", remaining_hunks as u64);
            obj.field_bool("conflict_open", true);
            obj.field_bool("ready_to_mark_resolved", ready_to_mark_resolved);
            obj.field_u64("replayed_descendants", 0);
            obj.field_array("replay_conflicts", |_| {});
            obj.field_array("resolved", |arr| {
                arr.object(|item| {
                    item.field_str("path", &String::from_utf8_lossy(path));
                    item.field_str("action", action);
                    item.field_u64("hunk", hunk_index as u64);
                    item.field_u64("remaining_hunks", remaining_hunks as u64);
                });
            });
            obj.field_null("checkout");
        });
    })
}

pub(super) fn conflict_origin_str(origin: ConflictOrigin) -> &'static str {
    match origin {
        ConflictOrigin::UndoRun => "undo_run",
        ConflictOrigin::Merge => "merge",
        ConflictOrigin::Rebase => "rebase",
    }
}

pub(super) type ShowConflictJsonItem = (
    Vec<u8>,
    conflict::ConflictSummary,
    bool,
    String,
    Vec<ParsedConflictHunk>,
);

pub(super) fn format_show_json(
    rev_id: &ObjectId,
    is_wc: bool,
    items: &[ShowConflictJsonItem],
) -> String {
    json::success_stream(
        "resolve",
        256usize.saturating_add(items.len().saturating_mul(512)),
        |w| {
            w.object(|obj| {
                obj.field_str("schema", RESOLVE_JSON_SCHEMA);
                obj.field_str("mode", "show");
                obj.field_str("revision", &rev_id.render());
                obj.field_bool("is_working_copy", is_wc);
                obj.field_array("conflicts", |arr| {
                    for (path, summary, modified, preview, hunks) in items {
                        arr.object(|item| {
                            write_conflict_summary_fields(
                                item,
                                path,
                                summary,
                                *modified,
                                Some(preview),
                                Some(hunks),
                            );
                        });
                    }
                });
            });
        },
    )
}

pub(super) fn write_conflict_summary_fields(
    obj: &mut JsonObject<'_>,
    path: &[u8],
    summary: &conflict::ConflictSummary,
    modified: bool,
    preview: Option<&str>,
    hunks: Option<&[ParsedConflictHunk]>,
) {
    obj.field_str("path", &String::from_utf8_lossy(path));
    obj.field_str("kind", summary.kind.as_str());
    obj.field_str("origin", conflict_origin_str(summary.origin));
    obj.field_bool("multi_sided", summary.is_multi_sided());
    obj.field_bool("modified_on_disk", modified);
    let effective_hunk_count = match (hunks, modified) {
        (Some(parsed), true) if summary.kind.is_text() => Some(parsed.len()),
        _ => summary.hunk_count,
    };
    match effective_hunk_count {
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
    if let Some(parsed_hunks) = hunks {
        obj.field_array("hunks", |arr| {
            for h in parsed_hunks {
                arr.object(|ho| {
                    ho.field_u64("index", h.index as u64);
                    ho.field_str("kind", h.kind.as_str());
                    ho.field_u64("start_line", h.start_line as u64);
                    ho.field_u64("end_line", h.end_line as u64);
                    ho.field_array("available_sides", |s_arr| {
                        for side in &h.available_sides {
                            s_arr.str(side);
                        }
                    });
                });
            }
        });
    }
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
