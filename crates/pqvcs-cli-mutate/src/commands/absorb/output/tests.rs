use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::ChangeId;

use super::*;
use crate::commands::absorb::route::{AbsorbHunkRecord, SkipReason, SkippedHunkRecord};
use crate::commands::absorb::{RewrittenRevRecord, RewrittenRole};

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for ch in chars.by_ref() {
                if ch == 'm' {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn fake_oid(seed: &[u8]) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, seed)
}

fn assert_parity(report: &AbsorbReport, expected_plain: &str) -> String {
    let plain = render_absorb_human(report, Style::plain());
    let colored = render_absorb_human(report, Style::colored());
    assert_eq!(plain, expected_plain);
    assert!(!plain.contains('\x1b'), "{plain}");
    assert!(colored.contains("\x1b["), "{colored}");
    assert_eq!(strip_ansi(&colored), plain);
    colored
}

fn sample_hunk(path: &[u8], target_rev: ObjectId, target_change: ChangeId) -> AbsorbHunkRecord {
    AbsorbHunkRecord {
        path: path.to_vec(),
        header: "@@ -1,3 +1,3 @@".into(),
        old_start: 1,
        old_count: 3,
        new_start: 1,
        new_count: 3,
        target_revision: target_rev,
        target_change_id: target_change,
        new_target_revision: None,
    }
}

fn sample_skipped(path: &[u8], header: Option<&str>, reason: SkipReason) -> SkippedHunkRecord {
    SkippedHunkRecord {
        path: path.to_vec(),
        header: header.map(str::to_owned),
        old_start: header.map(|_| 1),
        old_count: header.map(|_| 1),
        new_start: header.map(|_| 1),
        new_count: header.map(|_| 1),
        reason,
        detail: "cannot route".into(),
    }
}

#[test]
fn render_absorb_human_noop_and_skipped_only_parity() {
    let src_rev = fake_oid(b"src");
    let src_change = ChangeId::random().unwrap();

    let noop = AbsorbReport {
        dry_run: false,
        source_revision: src_rev.clone(),
        source_change_id: src_change,
        absorbed_hunks: Vec::new(),
        rewritten_revisions: Vec::new(),
        skipped_hunks: Vec::new(),
        conflicted_revs: Vec::new(),
    };
    let colored_noop = assert_parity(&noop, "nothing to absorb\n");
    assert!(colored_noop.contains(&Style::colored().dim("nothing to absorb")));

    let skipped_only = AbsorbReport {
        dry_run: true,
        source_revision: src_rev,
        source_change_id: src_change,
        absorbed_hunks: Vec::new(),
        rewritten_revisions: Vec::new(),
        skipped_hunks: vec![
            sample_skipped(b"new.txt", None, SkipReason::NewFile),
            sample_skipped(
                b"dir/bad\x1b[31m.txt",
                Some("@@ -2,1 +2,1 @@"),
                SkipReason::Ambiguous,
            ),
        ],
        conflicted_revs: Vec::new(),
    };
    let expected_skipped = concat!(
        "nothing to absorb (2 hunks skipped):\n",
        "  new.txt: new_file (cannot route)\n",
        "  dir/bad\\x1b[31m.txt @@ -2,1 +2,1 @@: ambiguous (cannot route)\n",
    );
    let colored_skipped = assert_parity(&skipped_only, expected_skipped);
    assert!(colored_skipped.contains(&Style::colored().path("dir/bad\\x1b[31m.txt")));
    assert!(colored_skipped.contains(&Style::colored().dim("@@ -2,1 +2,1 @@")));
    assert!(colored_skipped.contains(&Style::colored().dim("ambiguous (cannot route)")));
}

#[test]
fn render_absorb_human_clean_dry_run_skipped_and_conflict_parity() {
    let src_rev = fake_oid(b"src");
    let target_rev = fake_oid(b"target");
    let new_target_rev = fake_oid(b"new-target");
    let src_change = ChangeId::random().unwrap();
    let target_change = ChangeId::random().unwrap();
    let target_chg_pfx = change_prefix(&target_change);
    let target_rev_pfx = rev_prefix(&target_rev);

    let clean = AbsorbReport {
        dry_run: false,
        source_revision: src_rev.clone(),
        source_change_id: src_change,
        absorbed_hunks: vec![sample_hunk(b"app.txt", target_rev.clone(), target_change)],
        rewritten_revisions: vec![RewrittenRevRecord {
            change_id: target_change,
            old_revision: target_rev.clone(),
            new_revision: new_target_rev.clone(),
            role: RewrittenRole::Target,
        }],
        skipped_hunks: vec![sample_skipped(b"extra.txt", None, SkipReason::NewFile)],
        conflicted_revs: Vec::new(),
    };
    let expected_clean = format!(
        "absorbed 1 hunk into 1 revision (1 revision rewritten):\n  app.txt @@ -1,3 +1,3 @@ -> {target_chg_pfx} ({target_rev_pfx})\nskipped 1 hunk:\n  extra.txt: new_file (cannot route)\n"
    );
    let colored_clean = assert_parity(&clean, &expected_clean);
    assert!(colored_clean.contains(&Style::colored().ok("absorbed")));
    assert!(colored_clean.contains(&Style::colored().dim("(1 revision rewritten)")));
    assert!(colored_clean.contains(&Style::colored().path("app.txt")));
    assert!(colored_clean.contains(&Style::colored().dim("@@ -1,3 +1,3 @@")));
    assert!(colored_clean.contains(&Style::colored().change_id_unique(&target_chg_pfx)));
    assert!(colored_clean.contains(&Style::colored().revision_id_unique(&target_rev_pfx)));
    assert!(colored_clean.contains(&Style::colored().warning("skipped")));

    let dry_run = AbsorbReport {
        dry_run: true,
        source_revision: src_rev.clone(),
        source_change_id: src_change,
        absorbed_hunks: vec![sample_hunk(b"app.txt", target_rev.clone(), target_change)],
        rewritten_revisions: vec![RewrittenRevRecord {
            change_id: target_change,
            old_revision: target_rev.clone(),
            new_revision: new_target_rev.clone(),
            role: RewrittenRole::Target,
        }],
        skipped_hunks: Vec::new(),
        conflicted_revs: Vec::new(),
    };
    let expected_dry = format!(
        "would absorb 1 hunk into 1 revision (1 revision rewritten):\n  app.txt @@ -1,3 +1,3 @@ -> {target_chg_pfx} ({target_rev_pfx})\n"
    );
    let colored_dry = assert_parity(&dry_run, &expected_dry);
    assert!(colored_dry.contains(&Style::colored().header("would absorb")));

    let conflicted = AbsorbReport {
        dry_run: false,
        source_revision: src_rev,
        source_change_id: src_change,
        absorbed_hunks: vec![sample_hunk(b"app.txt", target_rev.clone(), target_change)],
        rewritten_revisions: vec![RewrittenRevRecord {
            change_id: target_change,
            old_revision: target_rev,
            new_revision: new_target_rev.clone(),
            role: RewrittenRole::Target,
        }],
        skipped_hunks: Vec::new(),
        conflicted_revs: vec![(new_target_rev, vec![b"app.txt".to_vec()])],
    };
    let plain_conflicted = render_absorb_human(&conflicted, Style::plain());
    let colored_conflicted = render_absorb_human(&conflicted, Style::colored());
    assert!(!plain_conflicted.contains('\x1b'));
    assert!(colored_conflicted.contains(&Style::colored().warning("absorbed")));
    assert_eq!(strip_ansi(&colored_conflicted), plain_conflicted);
}
