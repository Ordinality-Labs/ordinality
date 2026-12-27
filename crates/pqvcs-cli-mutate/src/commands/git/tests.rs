use pqvcs_kernel::git::{GitId, HeadState, ObjectFormat};
use pqvcs_kernel::history::EntryKind;

use super::super::diff::{DiffChangeKind, FileDiff};
use super::format::{
    format_pull_ahead, format_pull_dry_run_ahead, format_pull_dry_run_fetch,
    format_pull_dry_run_merge, format_pull_dry_run_rebase, format_pull_dry_run_up_to_date,
    format_pull_fast_forward, format_pull_up_to_date,
};
use super::*;
use crate::git::import::ImportSummary;
use crate::git::sync::{ExportRefChange, ExportSummary, RefChangeKind};
use crate::term::Style;

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            for next in chars.by_ref() {
                if next.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn assert_styled_parity(plain: &str, colored: &str) {
    assert!(
        !plain.contains('\x1b'),
        "plain output leaked ANSI: {plain:?}"
    );
    assert!(
        colored.contains('\x1b'),
        "colored output missing ANSI: {colored:?}"
    );
    assert_eq!(strip_ansi(colored), plain);
}

#[test]
fn format_sync_summary_reports_nothing_changed_when_empty() {
    let import = ImportSummary::default();
    let export = ExportSummary::default();
    assert!(sync_is_noop(&import, &export));

    let plain = format_sync_summary(&import, &export, Style::plain());
    assert_eq!(plain, "Git sync: nothing changed.\n");

    let colored = format_sync_summary(&import, &export, Style::colored());
    assert_styled_parity(&plain, &colored);
}

#[test]
fn format_sync_summary_reports_degraded_when_git_unavailable() {
    let both_import = ImportSummary {
        unavailable: true,
        ..ImportSummary::default()
    };
    let both_export = ExportSummary {
        unavailable: true,
        ..ExportSummary::default()
    };
    assert!(!sync_is_noop(&both_import, &both_export));

    let out = format_sync_summary(&both_import, &both_export, Style::plain());
    assert!(out.contains("degraded"), "{out}");
    assert!(!out.contains("nothing changed"), "{out}");
    assert_styled_parity(
        &out,
        &format_sync_summary(&both_import, &both_export, Style::colored()),
    );

    let export_only = format_sync_summary(
        &ImportSummary::default(),
        &ExportSummary {
            unavailable: true,
            ..ExportSummary::default()
        },
        Style::plain(),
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
                name: b"refs/heads/new".to_vec(),
                kind: RefChangeKind::Created,
            },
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
    assert!(!sync_is_noop(&import, &export));
    let plain = format_sync_summary(&import, &export, Style::plain());
    assert_eq!(
        plain,
        concat!(
            "Imported 3 commits from Git.\n",
            "Parked refs:\n",
            "  refs/ord/parked/main/1\n",
            "Exported 1 commit to Git.\n",
            "Updated refs:\n",
            "  created refs/heads/new\n",
            "  updated refs/heads/main\n",
            "  deleted refs/heads/old\n",
            "Updated HEAD: refs/heads/main\n",
            "Warnings (1):\n",
            "  could not export parent\n",
        )
    );
    let colored = format_sync_summary(&import, &export, Style::colored());
    assert_styled_parity(&plain, &colored);
    assert!(colored.contains("\x1b[32mcreated\x1b[0m"));
    assert!(colored.contains("\x1b[33mupdated\x1b[0m"));
    assert!(colored.contains("\x1b[31mdeleted\x1b[0m"));

    let detached = ExportSummary {
        head: Some(HeadState::Detached(
            GitId::new(ObjectFormat::Sha1, &[0xab; 20]).unwrap(),
        )),
        ..ExportSummary::default()
    };
    let detached_plain = format_sync_summary(&ImportSummary::default(), &detached, Style::plain());
    let detached_colored =
        format_sync_summary(&ImportSummary::default(), &detached, Style::colored());
    assert_styled_parity(&detached_plain, &detached_colored);

    let unborn = ExportSummary {
        head: Some(HeadState::Unborn(b"refs/heads/main".to_vec())),
        ..ExportSummary::default()
    };
    let unborn_plain = format_sync_summary(&ImportSummary::default(), &unborn, Style::plain());
    let unborn_colored = format_sync_summary(&ImportSummary::default(), &unborn, Style::colored());
    assert_styled_parity(&unborn_plain, &unborn_colored);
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
fn format_fetch_summary_supports_plain_and_colored_parity() {
    let empty = ImportSummary::default();
    let empty_plain = format_fetch_summary(&empty, Style::plain());
    assert_eq!(
        empty_plain,
        "Fetched from Git and synced remote-tracking refs.\n"
    );
    assert_styled_parity(
        &empty_plain,
        &format_fetch_summary(&empty, Style::colored()),
    );

    let imported = ImportSummary {
        commits: 2,
        parked_refs: vec![b"refs/ord/parked/feat/1".to_vec()],
        unavailable: false,
    };
    let plain = format_fetch_summary(&imported, Style::plain());
    assert_eq!(
        plain,
        concat!(
            "Fetched from Git and imported 2 commits.\n",
            "Parked refs:\n",
            "  refs/ord/parked/feat/1\n",
        )
    );
    assert_styled_parity(&plain, &format_fetch_summary(&imported, Style::colored()));
}

#[test]
fn format_push_dry_run_includes_remote_branches_and_force_mode() {
    let specs = vec!["feat-1".to_owned(), "feat-2".to_owned()];
    let out = format_push_dry_run("origin", &specs, true, false, false, Style::plain());
    assert_eq!(
        out,
        "Would push feat-1, feat-2 to origin (--force-with-lease).\n"
    );
    assert!(!out.contains("Exported "));
    assert_styled_parity(
        &out,
        &format_push_dry_run("origin", &specs, true, false, false, Style::colored()),
    );

    let plain = format_push_dry_run(
        "upstream",
        &["feat-1".to_owned()],
        false,
        false,
        false,
        Style::plain(),
    );
    assert_eq!(plain, "Would push feat-1 to upstream.\n");
    assert!(!plain.contains("Exported "));
    assert_styled_parity(
        &plain,
        &format_push_dry_run(
            "upstream",
            &["feat-1".to_owned()],
            false,
            false,
            false,
            Style::colored(),
        ),
    );

    let tags = format_push_dry_run("origin", &[], false, true, false, Style::plain());
    assert_eq!(tags, "Would push tags to origin.\n");
    assert_styled_parity(
        &tags,
        &format_push_dry_run("origin", &[], false, true, false, Style::colored()),
    );

    let delete = format_push_dry_run(
        "origin",
        &["old-branch".to_owned()],
        false,
        false,
        true,
        Style::plain(),
    );
    assert_eq!(delete, "Would delete old-branch on origin.\n");
    assert_styled_parity(
        &delete,
        &format_push_dry_run(
            "origin",
            &["old-branch".to_owned()],
            false,
            false,
            true,
            Style::colored(),
        ),
    );
}

#[test]
fn format_push_summary_and_git_status_messages_preserve_parity() {
    let export = ExportSummary {
        commits: 1,
        ..ExportSummary::default()
    };
    let specs = vec!["main".to_owned()];
    let plain = format_push_summary(
        "origin",
        &specs,
        false,
        false,
        false,
        &export,
        Style::plain(),
    );
    assert_eq!(
        plain,
        concat!(
            "Exported 1 commit to Git.\n",
            "Pushed main to origin and synced remote-tracking refs.\n",
        )
    );
    assert_styled_parity(
        &plain,
        &format_push_summary(
            "origin",
            &specs,
            false,
            false,
            false,
            &export,
            Style::colored(),
        ),
    );

    let deleted = format_push_summary(
        "origin",
        &["old-branch".to_owned()],
        false,
        false,
        true,
        &ExportSummary::default(),
        Style::plain(),
    );
    assert_eq!(
        deleted,
        "Deleted old-branch on origin and synced remote-tracking refs.\n"
    );
    assert_styled_parity(
        &deleted,
        &format_push_summary(
            "origin",
            &["old-branch".to_owned()],
            false,
            false,
            true,
            &ExportSummary::default(),
            Style::colored(),
        ),
    );

    assert_eq!(
        format_colocate_already(Style::plain()),
        "already colocated with Git; nothing to do\n"
    );
    assert_styled_parity(
        &format_colocate_already(Style::plain()),
        &format_colocate_already(Style::colored()),
    );

    assert_eq!(
        format_colocate_success(Style::plain()),
        "colocated with Git; use Git normally, or run 'ord git sync' for an explicit sync\n"
    );
    assert_styled_parity(
        &format_colocate_success(Style::plain()),
        &format_colocate_success(Style::colored()),
    );

    assert_eq!(
        format_push_stack_up_to_date(Style::plain()),
        "Git push: stack is already up to date.\n"
    );
    assert_styled_parity(
        &format_push_stack_up_to_date(Style::plain()),
        &format_push_stack_up_to_date(Style::colored()),
    );
}

#[test]
fn format_pull_and_dry_run_helpers_preserve_plain_and_colored_parity() {
    let up_plain = format_pull_up_to_date(Style::plain());
    assert_eq!(up_plain, "Already up to date.\n");
    assert_styled_parity(&up_plain, &format_pull_up_to_date(Style::colored()));

    let ahead_plain = format_pull_ahead("main", "origin/main", 2, Style::plain());
    assert_eq!(
        ahead_plain,
        "main is ahead of origin/main (2 commits); nothing to pull.\n"
    );
    assert_styled_parity(
        &ahead_plain,
        &format_pull_ahead("main", "origin/main", 2, Style::colored()),
    );

    let diffs = vec![FileDiff {
        path: b"remote.txt".to_vec(),
        old_path: None,
        similarity: None,
        change: DiffChangeKind::Added,
        before_kind: None,
        after_kind: Some(EntryKind::File),
        binary: false,
        insertions: Some(2),
        deletions: Some(0),
        patch: None,
    }];
    let ff_plain =
        format_pull_fast_forward("main", "abcdef01", "origin/main", 1, &diffs, Style::plain());
    assert!(
        ff_plain.starts_with("Fast-forwarded main to abcdef01 (origin/main, 1 commit)\n"),
        "{ff_plain}"
    );
    assert!(ff_plain.contains("remote.txt"), "{ff_plain}");
    assert!(
        ff_plain.contains("1 file changed, 2 insertions(+), 0 deletions(-)"),
        "{ff_plain}"
    );
    assert_styled_parity(
        &ff_plain,
        &format_pull_fast_forward(
            "main",
            "abcdef01",
            "origin/main",
            1,
            &diffs,
            Style::colored(),
        ),
    );

    let dry_fetch = format_pull_dry_run_fetch("origin", "main", "origin/main", Style::plain());
    assert_eq!(
        dry_fetch,
        "Would fetch from origin and integrate origin/main into main.\n"
    );
    assert_styled_parity(
        &dry_fetch,
        &format_pull_dry_run_fetch("origin", "main", "origin/main", Style::colored()),
    );

    let dry_up = format_pull_dry_run_up_to_date("origin", "main", "origin/main", Style::plain());
    assert_eq!(
        dry_up,
        "Would fetch from origin; main is currently up to date with origin/main.\n"
    );
    assert_styled_parity(
        &dry_up,
        &format_pull_dry_run_up_to_date("origin", "main", "origin/main", Style::colored()),
    );

    let dry_ahead = format_pull_dry_run_ahead("origin", "main", "origin/main", 3, Style::plain());
    assert_eq!(
        dry_ahead,
        "Would fetch from origin; main is ahead of origin/main (3 commits).\n"
    );
    assert_styled_parity(
        &dry_ahead,
        &format_pull_dry_run_ahead("origin", "main", "origin/main", 3, Style::colored()),
    );

    let dry_merge = format_pull_dry_run_merge("origin", "main", "origin/main", Style::plain());
    assert_eq!(
        dry_merge,
        "Would fetch from origin and merge origin/main into main.\n"
    );
    assert_styled_parity(
        &dry_merge,
        &format_pull_dry_run_merge("origin", "main", "origin/main", Style::colored()),
    );

    let dry_rebase = format_pull_dry_run_rebase("origin", "main", "origin/main", Style::plain());
    assert_eq!(
        dry_rebase,
        "Would fetch from origin and rebase main onto origin/main.\n"
    );
    assert_styled_parity(
        &dry_rebase,
        &format_pull_dry_run_rebase("origin", "main", "origin/main", Style::colored()),
    );
}
