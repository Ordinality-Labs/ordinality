use std::path::PathBuf;

use pqvcs_cli_inspect::commands::doctor::render;
use pqvcs_cli_inspect::commands::orphan::{
    OrphanClass, OrphanItem, OrphanReport, RecoveryGuidance, WorkingCopyMetadataStatus,
};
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

#[test]
fn render_clean_and_orphan_reports_preserve_strip_ansi_and_avoid_double_escaping() {
    let clean = OrphanReport {
        root: PathBuf::from("/tmp/repo-\x1b[31mclean"),
        colocated: false,
        items: Vec::new(),
        unsaved_paths: Vec::new(),
        metadata_status: WorkingCopyMetadataStatus::Ok,
    };
    let clean_plain = render(&clean, true, Style::plain());
    let clean_colored = render(&clean, true, Style::colored());
    assert!(!clean_plain.contains('\x1b'));
    assert!(clean_colored.contains('\x1b'));
    assert_eq!(strip_ansi(&clean_colored), clean_plain);
    assert!(clean_plain.contains("/tmp/repo-\\x1b[31mclean"));

    let dirty = OrphanReport {
        root: PathBuf::from("/tmp/repo"),
        colocated: true,
        items: vec![
            OrphanItem {
                class: OrphanClass::UnsavedFiles,
                id: "wc\\x1b[2J".to_owned(),
                summary: "command 'save\\x1b[31m--evil'".to_owned(),
                reachable_elsewhere: true,
                reachability_locations: vec!["refs/heads/\\x1b[1mmain".to_owned()],
                recovery: RecoveryGuidance::command("ord save -m 'ok\\x1b[0m'"),
                blocks_gc: true,
            },
            OrphanItem {
                class: OrphanClass::StaleLockOrRoot,
                id: ".git/index.lock".to_owned(),
                summary: "stale lock".to_owned(),
                reachable_elsewhere: false,
                reachability_locations: Vec::new(),
                recovery: RecoveryGuidance::manual("delete '\\x1b[31m.git/index.lock'"),
                blocks_gc: false,
            },
        ],
        unsaved_paths: Vec::new(),
        metadata_status: WorkingCopyMetadataStatus::Ok,
    };
    let plain = render(&dirty, false, Style::plain());
    let colored = render(&dirty, false, Style::colored());
    assert!(!plain.contains('\x1b'));
    assert!(colored.contains('\x1b'));
    assert_eq!(strip_ansi(&colored), plain);
    assert!(plain.contains("[blocks gc]"));
    assert!(plain.contains("wc\\x1b[2J"));
    assert!(plain.contains("command 'save\\x1b[31m--evil'"));
    assert!(!plain.contains("\\\\x1b"));
    assert!(plain.contains("refs/heads/\\x1b[1mmain"));
    assert!(plain.contains("next: run 'ord save -m 'ok\\x1b[0m''"));
    assert!(plain.contains("next: delete '\\x1b[31m.git/index.lock'"));
}
