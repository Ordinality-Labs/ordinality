use pqvcs_kernel::git::HeadState;

use super::*;
use crate::git::import::ImportSummary;
use crate::git::sync::{ExportRefChange, ExportSummary, RefChangeKind};

#[test]
fn format_sync_summary_reports_nothing_changed_when_empty() {
    let out = format_sync_summary(&ImportSummary::default(), &ExportSummary::default());
    assert_eq!(out, "Git sync: nothing changed.\n");
}

#[test]
fn format_sync_summary_reports_degraded_when_git_unavailable() {
    let out = format_sync_summary(
        &ImportSummary {
            unavailable: true,
            ..ImportSummary::default()
        },
        &ExportSummary {
            unavailable: true,
            ..ExportSummary::default()
        },
    );
    assert!(out.contains("degraded"), "{out}");
    assert!(!out.contains("nothing changed"), "{out}");

    let export_only = format_sync_summary(
        &ImportSummary::default(),
        &ExportSummary {
            unavailable: true,
            ..ExportSummary::default()
        },
    );
    assert!(export_only.contains("degraded"), "{export_only}");
    assert!(!export_only.contains("nothing changed"), "{export_only}");
}

#[test]
fn format_sync_summary_reports_imports_exports_refs_head_and_warnings() {
    let import = ImportSummary {
        commits: 2,
        parked_refs: vec![b"refs/ord/parked/main/1".to_vec()],
        unavailable: false,
    };
    let export = ExportSummary {
        commits: 1,
        updates: vec![
            ExportRefChange {
                name: b"refs/heads/main".to_vec(),
                kind: RefChangeKind::Updated,
            },
            ExportRefChange {
                name: b"refs/heads/old".to_vec(),
                kind: RefChangeKind::Deleted,
            },
        ],
        head: Some(HeadState::Attached(b"refs/heads/main".to_vec())),
        warnings: vec!["could not export parent".to_owned()],
        reimported: ImportSummary {
            commits: 1,
            parked_refs: Vec::new(),
            unavailable: false,
        },
        unavailable: false,
    };
    let out = format_sync_summary(&import, &export);
    assert_eq!(
        out,
        concat!(
            "Imported 3 commits from Git.\n",
            "Parked refs:\n",
            "  refs/ord/parked/main/1\n",
            "Exported 1 commit to Git.\n",
            "Updated refs:\n",
            "  updated refs/heads/main\n",
            "  deleted refs/heads/old\n",
            "Updated HEAD: refs/heads/main\n",
            "Warnings (1):\n",
            "  could not export parent\n",
        )
    );
}

#[test]
fn is_excluded_trunk_uses_remote_head_or_falls_back_to_main_and_master() {
    assert!(is_excluded_trunk("main", None));
    assert!(is_excluded_trunk("master", None));
    assert!(!is_excluded_trunk("develop", None));
    assert!(!is_excluded_trunk("feat-1", None));

    assert!(is_excluded_trunk("develop", Some("develop")));
    assert!(!is_excluded_trunk("main", Some("develop")));
    assert!(!is_excluded_trunk("master", Some("develop")));
}

#[test]
fn format_push_dry_run_includes_remote_branches_and_force_mode() {
    let specs = vec!["feat-1".to_owned(), "feat-2".to_owned()];
    let out = format_push_dry_run("origin", &specs, true, false, false);
    assert_eq!(
        out,
        "Would push feat-1, feat-2 to origin (--force-with-lease).\n"
    );
    assert!(!out.contains("Exported "));

    let plain = format_push_dry_run("upstream", &["feat-1".to_owned()], false, false, false);
    assert_eq!(plain, "Would push feat-1 to upstream.\n");
    assert!(!plain.contains("Exported "));

    let tags = format_push_dry_run("origin", &[], false, true, false);
    assert_eq!(tags, "Would push tags to origin.\n");

    let delete = format_push_dry_run("origin", &["old-branch".to_owned()], false, false, true);
    assert_eq!(delete, "Would delete old-branch on origin.\n");
}

#[test]
fn pull_stack_auto_resolved_cache_line_preserves_parity_and_escapes_paths() {
    use crate::term::{strip_ansi, Style};

    let path = b"src/\x1b[31mconflict\n.txt";
    let plain = pull_stack::format_auto_resolved_cache_line(path, Style::plain());
    let colored = pull_stack::format_auto_resolved_cache_line(path, Style::colored());

    assert!(!plain.contains('\x1b'));
    assert!(colored.contains('\x1b'));
    assert_eq!(strip_ansi(&colored), plain);
    assert_eq!(
        plain,
        "Auto-resolved src/\\x1b[31mconflict\\x0a.txt from cache.\n"
    );
}
