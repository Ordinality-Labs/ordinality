use super::{cache, format, format_conflict_entry, render_partial_tool_summary, render_resolved};
use crate::term::{strip_ansi, Presentation, Style, TimeFormat};
use crate::wc::checkout::{CheckoutReport, Rescue};
use crate::wc::conflict::{ConflictKind, ConflictSummary, SideSummary};
use crate::wc::state::Entry;
use pqvcs_cli_wc::wc::resolution_cache::{CachedEntryInfo, CachedResolution};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{ChangeId, ConflictOrigin, EntryKind};

fn sample_side(kind_name: &'static str, detail: Option<&str>) -> SideSummary {
    SideSummary {
        kind_name,
        detail: detail.map(str::to_owned),
    }
}

fn sample_two_sided_summary() -> ConflictSummary {
    let cur = sample_side("file", Some("12 bytes"));
    let base = sample_side("file", Some("10 bytes"));
    let oth = sample_side("file", Some("14 bytes"));
    ConflictSummary {
        origin: ConflictOrigin::Rebase,
        kind: ConflictKind::Text,
        hunk_count: Some(2),
        current: cur.clone(),
        after: base.clone(),
        before: oth.clone(),
        bases: vec![base],
        adds: vec![cur, oth],
    }
}

fn sample_multi_sided_summary() -> ConflictSummary {
    let s1 = sample_side("file", Some("12 bytes"));
    let s2 = sample_side("file", Some("14 bytes"));
    let s3 = sample_side("executable", Some("16 bytes"));
    let b1 = sample_side("file", Some("10 bytes"));
    let b2 = sample_side("absent", None);
    ConflictSummary {
        origin: ConflictOrigin::Merge,
        kind: ConflictKind::Text,
        hunk_count: Some(1),
        current: s1.clone(),
        after: b1.clone(),
        before: s2.clone(),
        bases: vec![b1, b2],
        adds: vec![s1, s2, s3],
    }
}

#[test]
fn format_conflict_entry_two_sided_preserves_plain_and_colored_parity() {
    let summary = sample_two_sided_summary();
    let plain = format_conflict_entry(b"src/lib.rs", &summary, true, Style::plain());
    let colored = format_conflict_entry(b"src/lib.rs", &summary, true, Style::colored());

    assert!(!plain.contains('\x1b'));
    assert!(colored.contains('\x1b'));
    assert_eq!(strip_ansi(&colored), plain);
    assert!(plain.contains("src/lib.rs [text, rebase] (modified on disk)\n"));
    assert!(plain.contains("  hunks:   2 conflicting hunks\n"));
    assert!(plain.contains("  ours:    file (12 bytes)\n"));
}

#[test]
fn format_conflict_entry_multi_sided_and_escaping() {
    let summary = sample_multi_sided_summary();
    let malicious = b"bad/\x1b[31mevil\n.rs";
    let plain = format_conflict_entry(malicious, &summary, false, Style::plain());
    let colored = format_conflict_entry(malicious, &summary, false, Style::colored());

    assert!(!plain.contains('\x1b'));
    assert!(colored.contains('\x1b'));
    assert_eq!(strip_ansi(&colored), plain);
    assert!(plain.contains("bad/\\x1b[31mevil\\x0a.rs [text, merge, 3 sides]\n"));
    assert!(plain.contains("  hunks:   1 conflicting hunk\n"));
    assert!(plain.contains("  side 1:  file (12 bytes)\n"));
    assert!(plain.contains("  side 3:  executable (16 bytes)\n"));
    assert!(plain.contains("  base 2:  absent\n"));
}

#[test]
fn format_no_conflicts_preserves_parity() {
    let plain = format::format_no_conflicts(Style::plain());
    let colored = format::format_no_conflicts(Style::colored());

    assert_eq!(plain, "no conflicts\n");
    assert!(!plain.contains('\x1b'));
    assert!(colored.contains('\x1b'));
    assert_eq!(strip_ansi(&colored), plain);
}

#[test]
fn render_partial_tool_summary_preserves_parity_and_escapes_paths() {
    let committed = vec![b"ok.txt".to_vec(), b"dir/\x1b[32mctrl.txt".to_vec()];
    let remaining = vec![b"left\tbehind.txt".to_vec()];

    let plain = render_partial_tool_summary(&committed, &remaining, Style::plain());
    let colored = render_partial_tool_summary(&committed, &remaining, Style::colored());

    assert!(!plain.contains('\x1b'));
    assert!(colored.contains('\x1b'));
    assert_eq!(strip_ansi(&colored), plain);
    assert!(plain.contains("saved 2 resolved file(s): ok.txt, dir/\\x1b[32mctrl.txt\n"));
    assert!(plain.contains("remaining conflict(s) (1): left\\x09behind.txt\n"));
}

#[test]
fn render_resolved_preserves_parity_and_escapes_paths() {
    let resolved = vec![(b"src/\x1b[1mapp.rs".to_vec(), "took ours".to_owned())];
    let report = CheckoutReport {
        rescues: vec![Rescue {
            op: ObjectId::of_encoded(HashAlgorithm::Sha384, b"op"),
            revision: ObjectId::of_encoded(HashAlgorithm::Sha384, b"rev"),
            change: ChangeId::random().unwrap(),
            paths: vec![b"dirty.txt".to_vec()],
        }],
        unmaterialized: vec![b"weird\x1bfile".to_vec()],
        pending: vec![b"locked\nfile".to_vec()],
        ..CheckoutReport::default()
    };

    let plain = render_resolved(&resolved, Some(&report), Style::plain());
    let colored = render_resolved(&resolved, Some(&report), Style::colored());

    assert!(!plain.contains('\x1b'));
    assert!(colored.contains('\x1b'));
    assert_eq!(strip_ansi(&colored), plain);
    assert!(plain.contains("resolved src/\\x1b[1mapp.rs (took ours)\n"));
    assert!(plain.contains("rescued 1 files into "));
    assert!(plain.contains("unmaterialized weird\\x1bfile\n"));
    assert!(plain.contains("pending locked\\x0afile\n"));
}

#[test]
fn format_cache_list_renders_utc_and_relative_ms_timestamps_and_escapes_paths() {
    let target = ObjectId::of_encoded(HashAlgorithm::Sha384, b"target");
    // 2026-01-15T12:00:00Z in Unix epoch milliseconds.
    let created_ms: u64 = 1_768_478_400_000;
    // 5 minutes later in milliseconds.
    let now_ms: u64 = created_ms.saturating_add(5 * 60 * 1000);

    let entries = vec![
        CachedEntryInfo {
            key: "0123456789abcdef0123456789abcdef".to_owned(),
            created_at: created_ms,
            resolution: CachedResolution::Entry(Entry {
                kind: EntryKind::File,
                target: target.clone(),
            }),
            path_hint: Some(b"src/\x1b[31mconflict.txt".to_vec()),
        },
        CachedEntryInfo {
            key: "fedcba9876543210fedcba9876543210".to_owned(),
            created_at: created_ms,
            resolution: CachedResolution::Absent,
            path_hint: None,
        },
    ];

    let plain_utc = Presentation {
        color: false,
        time: TimeFormat::Utc,
        ..Presentation::plain()
    };
    let colored_utc = Presentation {
        color: true,
        time: TimeFormat::Utc,
        ..Presentation::plain()
    };
    let out_plain_utc = cache::format_cache_list(&entries, plain_utc, now_ms);
    let out_colored_utc = cache::format_cache_list(&entries, colored_utc, now_ms);

    assert!(!out_plain_utc.contains('\x1b'));
    assert!(out_colored_utc.contains('\x1b'));
    assert_eq!(strip_ansi(&out_colored_utc), out_plain_utc);
    assert!(out_plain_utc
        .contains("0123456789ab 2026-01-15T12:00:00Z src/\\x1b[31mconflict.txt [file] -> "));
    assert!(out_plain_utc.contains("fedcba987654 2026-01-15T12:00:00Z [absent]\n"));

    let plain_rel = Presentation {
        color: false,
        time: TimeFormat::Relative,
        ..Presentation::plain()
    };
    let colored_rel = Presentation {
        color: true,
        time: TimeFormat::Relative,
        ..Presentation::plain()
    };
    let out_plain_rel = cache::format_cache_list(&entries, plain_rel, now_ms);
    let out_colored_rel = cache::format_cache_list(&entries, colored_rel, now_ms);

    assert!(!out_plain_rel.contains('\x1b'));
    assert!(out_colored_rel.contains('\x1b'));
    assert_eq!(strip_ansi(&out_colored_rel), out_plain_rel);
    assert!(out_plain_rel.contains("0123456789ab 5m ago src/\\x1b[31mconflict.txt [file] -> "));
    assert!(out_plain_rel.contains("fedcba987654 5m ago [absent]\n"));
}

#[test]
fn format_cache_list_empty_and_clear_preserve_parity() {
    let plain_pres = Presentation::plain();
    let colored_pres = Presentation {
        color: true,
        ..Presentation::plain()
    };

    let empty_plain = cache::format_cache_list(&[], plain_pres, 0);
    let empty_colored = cache::format_cache_list(&[], colored_pres, 0);
    assert_eq!(empty_plain, "no cached resolutions\n");
    assert!(!empty_plain.contains('\x1b'));
    assert!(empty_colored.contains('\x1b'));
    assert_eq!(strip_ansi(&empty_colored), empty_plain);

    for (count, expected) in [
        (0, "resolution cache is already empty\n"),
        (1, "cleared 1 cached resolution\n"),
        (3, "cleared 3 cached resolutions\n"),
    ] {
        let plain = cache::format_cache_clear(count, Style::plain());
        let colored = cache::format_cache_clear(count, Style::colored());
        assert_eq!(plain, expected);
        assert!(!plain.contains('\x1b'));
        assert!(colored.contains('\x1b'));
        assert_eq!(strip_ansi(&colored), plain);
    }
}
