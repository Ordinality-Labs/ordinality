//! Human and JSON rendering for [`GcSummary`].

use std::fmt::Write as _;

use super::GcSummary;
use crate::commands::orphan::OrphanItem;
use crate::display::escape;
use crate::json::{self, Json};
use crate::term::Style;
use pqvcs_cli_runtime::term::format_bytes;

/// Human-readable output for `ord gc`.
pub fn render(summary: &GcSummary, style: Style) -> String {
    if summary.dry_run {
        let total_removable_files = summary
            .loose_removed
            .saturating_add(summary.unreachable_removed)
            .saturating_add(summary.temp_files_removed)
            .saturating_add(summary.discarded_sidecars_removed);
        let total_removable_bytes = summary
            .loose_bytes_removed
            .saturating_add(summary.unreachable_bytes_removed)
            .saturating_add(summary.temp_bytes_removed)
            .saturating_add(summary.discarded_sidecar_bytes_removed)
            .saturating_add(summary.pack_bytes_reclaimed);
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{} {} reachable objects",
            style.header("dry-run:"),
            summary.reachable_objects,
        );
        let _ = writeln!(
            out,
            "  {} {} objects ({})",
            style.header("pack:"),
            summary.packed_objects,
            format_bytes(summary.packed_uncompressed_bytes),
        );
        let _ = writeln!(
            out,
            "  {} {} packs ({})",
            style.header("consolidate:"),
            summary.packs_consolidated,
            format_bytes(summary.pack_bytes_reclaimed),
        );
        let _ = writeln!(
            out,
            "  {} {} unreachable, {} temp files, {} temp dirs, {} discarded sidecars",
            style.header("remove:"),
            summary.unreachable_removed,
            summary.temp_files_removed,
            summary.temp_dirs_removed,
            summary.discarded_sidecars_removed,
        );
        let _ = writeln!(
            out,
            "  {} {} files ({} before compression)",
            style.header("reclaimable:"),
            total_removable_files,
            format_bytes(total_removable_bytes),
        );
        if summary.oplog_ops_compacted > 0 {
            let _ = writeln!(
                out,
                "oplog: would compact {} operations into a checkpoint ({} bytes currently)",
                summary.oplog_ops_compacted, summary.oplog_bytes_before,
            );
        }
        if summary.archives_pruned > 0 {
            let _ = writeln!(
                out,
                "oplog-archive: would prune {} archived prefix(es) ({} bytes)",
                summary.archives_pruned, summary.archive_bytes_pruned,
            );
        }
        if summary.guard_blocked {
            let _ = writeln!(
                out,
                "{} would block a real 'ord gc' ({} blocking orphan item(s)); run 'ord doctor' to inspect recovery commands",
                style.warning("safety guard:"),
                summary.blocking_orphans.len(),
            );
        }
        out
    } else {
        let bytes_reclaimed = summary
            .metadata_bytes_before
            .saturating_sub(summary.metadata_bytes_after);
        let files_reclaimed = summary
            .metadata_files_before
            .saturating_sub(summary.metadata_files_after);
        let mut out = String::new();
        let _ = writeln!(out, "{} compacted repository", style.ok("gc:"));
        let _ = writeln!(
            out,
            "  {} {} objects ({} -> {})",
            style.header("packed:"),
            summary.packed_objects,
            format_bytes(summary.packed_uncompressed_bytes),
            format_bytes(summary.pack_bytes_written),
        );
        let _ = writeln!(
            out,
            "  {} {} packs ({} reclaimed)",
            style.header("consolidated:"),
            summary.packs_consolidated,
            format_bytes(summary.pack_bytes_reclaimed),
        );
        let _ = writeln!(
            out,
            "  {} {} loose, {} unreachable, {} temp, {} temp dirs, {} discarded sidecars",
            style.header("removed:"),
            summary.loose_removed,
            summary.unreachable_removed,
            summary.temp_files_removed,
            summary.temp_dirs_removed,
            summary.discarded_sidecars_removed,
        );
        let _ = writeln!(
            out,
            "  {} {} and {} files ({} -> {}, {} -> {} files)",
            style.header("reclaimed:"),
            format_bytes(bytes_reclaimed),
            files_reclaimed,
            format_bytes(summary.metadata_bytes_before),
            format_bytes(summary.metadata_bytes_after),
            summary.metadata_files_before,
            summary.metadata_files_after,
        );
        if summary.oplog_ops_compacted > 0 {
            let _ = writeln!(
                out,
                "oplog: compacted {} operations ({} -> {} bytes, reclaimed {} bytes)",
                summary.oplog_ops_compacted,
                summary.oplog_bytes_before,
                summary.oplog_bytes_after,
                summary.oplog_bytes_reclaimed,
            );
        }
        if summary.archives_pruned > 0 {
            let _ = writeln!(
                out,
                "oplog-archive: pruned {} archived prefix(es) ({} bytes)",
                summary.archives_pruned, summary.archive_bytes_pruned,
            );
        }
        if let Some(rev) = &summary.rescued_revision {
            let escaped_rev = escape(rev.as_bytes());
            let _ = writeln!(
                out,
                "{} unsaved working-copy files into revision {} {}",
                style.ok("rescued"),
                style.revision_id_unique(&escaped_rev),
                style.warning("(RESCUE)"),
            );
        }
        out
    }
}

/// Streams the stable JSON representation of a `GcSummary`.
pub(crate) fn write_summary_json<S: json::JsonSink>(
    w: &mut json::JsonWriter<S>,
    summary: &GcSummary,
) {
    w.object(|obj| {
        obj.field_bool("dry_run", summary.dry_run);
        obj.field_u64("reachable_objects", summary.reachable_objects);
        obj.field_u64("packed_objects", summary.packed_objects);
        obj.field_u64(
            "packed_uncompressed_bytes",
            summary.packed_uncompressed_bytes,
        );
        obj.field_u64("pack_bytes_written", summary.pack_bytes_written);
        obj.field_u64("packs_consolidated", summary.packs_consolidated);
        obj.field_u64("pack_bytes_reclaimed", summary.pack_bytes_reclaimed);
        obj.field_u64("loose_removed", summary.loose_removed);
        obj.field_u64("loose_bytes_removed", summary.loose_bytes_removed);
        obj.field_u64("unreachable_removed", summary.unreachable_removed);
        obj.field_u64(
            "unreachable_bytes_removed",
            summary.unreachable_bytes_removed,
        );
        obj.field_u64("temp_files_removed", summary.temp_files_removed);
        obj.field_u64("temp_dirs_removed", summary.temp_dirs_removed);
        obj.field_u64("temp_bytes_removed", summary.temp_bytes_removed);
        obj.field_u64(
            "discarded_sidecars_removed",
            summary.discarded_sidecars_removed,
        );
        obj.field_u64(
            "discarded_sidecar_bytes_removed",
            summary.discarded_sidecar_bytes_removed,
        );
        obj.field_u64("metadata_bytes_before", summary.metadata_bytes_before);
        obj.field_u64("metadata_bytes_after", summary.metadata_bytes_after);
        obj.field_u64("metadata_files_before", summary.metadata_files_before);
        obj.field_u64("metadata_files_after", summary.metadata_files_after);
        obj.field_bool("guard_blocked", summary.guard_blocked);
        obj.field_array("blocking_orphans", |arr| {
            for item in &summary.blocking_orphans {
                arr.object(|o| {
                    o.field_str("class", item.class.as_str());
                    o.field_str("id", &item.id);
                    o.field_str("summary", &item.summary);
                    o.field_bool("reachable_elsewhere", item.reachable_elsewhere);
                    o.field_array("reachability_locations", |locs| {
                        for loc in &item.reachability_locations {
                            locs.str(loc);
                        }
                    });
                    o.field_opt_str("recovery_command", item.recovery.command.as_deref());
                    o.field_str("recovery_guidance", &item.recovery.guidance);
                    o.field_bool("blocks_gc", item.blocks_gc);
                });
            }
        });
        obj.field_opt_str("rescued_revision", summary.rescued_revision.as_deref());
        obj.field_u64("oplog_ops_compacted", summary.oplog_ops_compacted);
        obj.field_u64("oplog_bytes_before", summary.oplog_bytes_before);
        obj.field_u64("oplog_bytes_after", summary.oplog_bytes_after);
        obj.field_u64("oplog_bytes_reclaimed", summary.oplog_bytes_reclaimed);
        obj.field_u64("archives_pruned", summary.archives_pruned);
        obj.field_u64("archive_bytes_pruned", summary.archive_bytes_pruned);
    });
}

/// Stable JSON representation of a `GcSummary`.
pub fn summary_json(summary: &GcSummary) -> Json {
    Json::Object(vec![
        ("dry_run", Json::Bool(summary.dry_run)),
        ("reachable_objects", Json::Number(summary.reachable_objects)),
        ("packed_objects", Json::Number(summary.packed_objects)),
        (
            "packed_uncompressed_bytes",
            Json::Number(summary.packed_uncompressed_bytes),
        ),
        (
            "pack_bytes_written",
            Json::Number(summary.pack_bytes_written),
        ),
        (
            "packs_consolidated",
            Json::Number(summary.packs_consolidated),
        ),
        (
            "pack_bytes_reclaimed",
            Json::Number(summary.pack_bytes_reclaimed),
        ),
        ("loose_removed", Json::Number(summary.loose_removed)),
        (
            "loose_bytes_removed",
            Json::Number(summary.loose_bytes_removed),
        ),
        (
            "unreachable_removed",
            Json::Number(summary.unreachable_removed),
        ),
        (
            "unreachable_bytes_removed",
            Json::Number(summary.unreachable_bytes_removed),
        ),
        (
            "temp_files_removed",
            Json::Number(summary.temp_files_removed),
        ),
        ("temp_dirs_removed", Json::Number(summary.temp_dirs_removed)),
        (
            "temp_bytes_removed",
            Json::Number(summary.temp_bytes_removed),
        ),
        (
            "discarded_sidecars_removed",
            Json::Number(summary.discarded_sidecars_removed),
        ),
        (
            "discarded_sidecar_bytes_removed",
            Json::Number(summary.discarded_sidecar_bytes_removed),
        ),
        (
            "metadata_bytes_before",
            Json::Number(summary.metadata_bytes_before),
        ),
        (
            "metadata_bytes_after",
            Json::Number(summary.metadata_bytes_after),
        ),
        (
            "metadata_files_before",
            Json::Number(summary.metadata_files_before),
        ),
        (
            "metadata_files_after",
            Json::Number(summary.metadata_files_after),
        ),
        ("guard_blocked", Json::Bool(summary.guard_blocked)),
        (
            "blocking_orphans",
            Json::Array(
                summary
                    .blocking_orphans
                    .iter()
                    .map(OrphanItem::to_json)
                    .collect(),
            ),
        ),
        (
            "rescued_revision",
            match &summary.rescued_revision {
                Some(rev) => Json::text(rev),
                None => Json::Null,
            },
        ),
        (
            "oplog_ops_compacted",
            Json::Number(summary.oplog_ops_compacted),
        ),
        (
            "oplog_bytes_before",
            Json::Number(summary.oplog_bytes_before),
        ),
        ("oplog_bytes_after", Json::Number(summary.oplog_bytes_after)),
        (
            "oplog_bytes_reclaimed",
            Json::Number(summary.oplog_bytes_reclaimed),
        ),
        ("archives_pruned", Json::Number(summary.archives_pruned)),
        (
            "archive_bytes_pruned",
            Json::Number(summary.archive_bytes_pruned),
        ),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::orphan::{OrphanClass, RecoveryGuidance};

    fn strip_ansi(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut bytes = s.bytes().peekable();
        while let Some(b) = bytes.next() {
            if b == 0x1b && bytes.peek() == Some(&b'[') {
                bytes.next();
                for c in bytes.by_ref() {
                    if (0x40..=0x7e).contains(&c) {
                        break;
                    }
                }
            } else {
                out.push(b as char);
            }
        }
        out
    }

    fn sample_summary(dry_run: bool) -> GcSummary {
        GcSummary {
            dry_run,
            reachable_objects: 42,
            packed_objects: 10,
            packed_uncompressed_bytes: 1536,
            pack_bytes_written: 512,
            packs_consolidated: 2,
            pack_bytes_reclaimed: 2048,
            loose_removed: 10,
            loose_bytes_removed: 1536,
            unreachable_removed: 1,
            unreachable_bytes_removed: 256,
            temp_files_removed: 1,
            temp_dirs_removed: 0,
            temp_bytes_removed: 128,
            discarded_sidecars_removed: 1,
            discarded_sidecar_bytes_removed: 128,
            metadata_bytes_before: 4096,
            metadata_bytes_after: 1024,
            metadata_files_before: 20,
            metadata_files_after: 5,
            guard_blocked: dry_run,
            blocking_orphans: if dry_run {
                vec![OrphanItem {
                    class: OrphanClass::UnsavedFiles,
                    id: "working-copy".to_owned(),
                    summary: "1 unsaved file".to_owned(),
                    reachable_elsewhere: false,
                    reachability_locations: Vec::new(),
                    recovery: RecoveryGuidance::command("ord save"),
                    blocks_gc: true,
                }]
            } else {
                Vec::new()
            },
            rescued_revision: if dry_run {
                None
            } else {
                Some("deadbeef\x1b[31m".to_owned())
            },
            oplog_ops_compacted: 0,
            oplog_bytes_before: 0,
            oplog_bytes_after: 0,
            oplog_bytes_reclaimed: 0,
            archives_pruned: 0,
            archive_bytes_pruned: 0,
        }
    }

    #[test]
    fn dry_run_render_formats_units_and_preserves_strip_ansi_parity() {
        let summary = sample_summary(true);
        let plain = render(&summary, Style::plain());
        let colored = render(&summary, Style::colored());
        assert!(!plain.contains('\x1b'));
        assert!(colored.contains('\x1b'));
        assert_eq!(strip_ansi(&colored), plain);
        assert!(plain.contains("dry-run: 42 reachable objects\n"));
        assert!(plain.contains("  pack: 10 objects (1.5 KiB)\n"));
        assert!(plain.contains("  consolidate: 2 packs (2 KiB)\n"));
        assert!(plain.contains("  reclaimable: 13 files (4 KiB before compression)\n"));
        assert!(plain.contains("safety guard: would block a real 'ord gc'"));
    }

    #[test]
    fn real_render_formats_units_escapes_rescue_id_and_preserves_strip_ansi_parity() {
        let summary = sample_summary(false);
        let plain = render(&summary, Style::plain());
        let colored = render(&summary, Style::colored());
        assert!(!plain.contains('\x1b'));
        assert!(colored.contains('\x1b'));
        assert_eq!(strip_ansi(&colored), plain);
        assert!(plain.contains("gc: compacted repository\n"));
        assert!(plain.contains("  packed: 10 objects (1.5 KiB -> 512 B)\n"));
        assert!(plain.contains("  reclaimed: 3 KiB and 15 files (4 KiB -> 1 KiB, 20 -> 5 files)\n"));
        assert!(plain.contains("deadbeef\\x1b[31m"));
    }
}
