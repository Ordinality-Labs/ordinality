use pqvcs_cli_inspect::commands::gc::render::render;
use pqvcs_cli_inspect::commands::gc::GcSummary;
use pqvcs_cli_inspect::commands::orphan::{OrphanClass, OrphanItem, RecoveryGuidance};
use pqvcs_cli_runtime::term::Style;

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
