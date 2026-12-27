use pqvcs_cli_mutate::commands::stash::render::{
    render_stash_drop, render_stash_list, render_stash_pop, render_stash_pop_dry_run_conflicts,
    render_stash_push, render_stash_show_header, StashListRow, StashShowHeader,
};
use pqvcs_cli_runtime::term::{Style, TimeFormat};

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            i += 2;
            while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
        } else {
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

#[test]
fn stash_list_colored_matches_plain_and_escapes_control_chars() {
    let now = 1_700_000_000_000u64;
    let rows = vec![
        StashListRow {
            index: 0,
            change_id_full: "kmzqwpstabcdef123456".to_owned(),
            rev_hex_full: "deadbeef0011223344556677".to_owned(),
            time_ms: now - 120_000,
            file_count: 2,
            description: b"wip \x1b[31mred\x1b[0m\nline".to_vec(),
        },
        StashListRow {
            index: 1,
            change_id_full: "kmzqwxyzabcdef123456".to_owned(),
            rev_hex_full: "deadcafe0011223344556677".to_owned(),
            time_ms: now - 3_600_000,
            file_count: 1,
            description: Vec::new(),
        },
    ];

    for time_mode in [TimeFormat::Utc, TimeFormat::Relative] {
        let plain = render_stash_list(&rows, Style::plain(), time_mode, now);
        let colored = render_stash_list(&rows, Style::colored(), time_mode, now);
        assert!(colored.contains('\x1b'));
        assert!(!plain.contains('\x1b'));
        assert_eq!(strip_ansi(&colored), plain);
        assert!(plain.contains("2 files"));
        assert!(plain.contains("1 file"));
        // Raw ESC from description must be escaped before ANSI styling.
        assert!(!plain.contains("\x1b[31m"));
        assert!(!colored.contains("\x1b[31mred"));
    }
}

#[test]
fn stash_list_empty_state_matches_plain() {
    let plain = render_stash_list(&[], Style::plain(), TimeFormat::Utc, 0);
    let colored = render_stash_list(&[], Style::colored(), TimeFormat::Utc, 0);
    assert_eq!(plain, "no stashes\n");
    assert!(colored.contains('\x1b'));
    assert_eq!(strip_ansi(&colored), plain);
}

#[test]
fn stash_show_header_and_mutations_match_plain() {
    let now = 1_700_000_000_000u64;
    let header = StashShowHeader {
        index: 0,
        change_id_full: "kmzqwpstabcdef123456",
        rev_hex_full: "deadbeef0011223344556677",
        rev_full: "sha384:deadbeef0011223344556677",
        time_ms: now,
        description: b"fix \x1b[32minject\x1b[0m",
    };
    let mut plain_hdr = String::new();
    let mut colored_hdr = String::new();
    render_stash_show_header(
        &mut plain_hdr,
        &header,
        Style::plain(),
        TimeFormat::Utc,
        now,
    );
    render_stash_show_header(
        &mut colored_hdr,
        &header,
        Style::colored(),
        TimeFormat::Utc,
        now,
    );
    assert!(colored_hdr.contains('\x1b'));
    assert!(!plain_hdr.contains('\x1b'));
    assert_eq!(strip_ansi(&colored_hdr), plain_hdr);
    assert!(plain_hdr.contains("Stash:    stash@{0}"));
    assert!(plain_hdr.contains("Change:   kmzqwpst"));
    assert!(plain_hdr.contains("Revision: deadbeef0011"));
    assert!(plain_hdr.contains("Created:  "));
    assert!(plain_hdr.contains("Message:  "));
    assert!(!colored_hdr.contains("\x1b[32minject"));

    let push_plain = render_stash_push("kmzqwpst", "deadbeef0011", b"wip", Style::plain());
    let push_colored = render_stash_push("kmzqwpst", "deadbeef0011", b"wip", Style::colored());
    assert_eq!(strip_ansi(&push_colored), push_plain);

    let pop_plain = render_stash_pop(0, "kmzqwpst", "deadbeef0011", b"wip", 2, Style::plain());
    let pop_colored = render_stash_pop(0, "kmzqwpst", "deadbeef0011", b"wip", 2, Style::colored());
    assert_eq!(strip_ansi(&pop_colored), pop_plain);
    assert!(pop_plain.contains("2 conflicted paths; run 'ord resolve --list' to inspect"));

    let dry_plain = render_stash_pop_dry_run_conflicts(1, Style::plain());
    let dry_colored = render_stash_pop_dry_run_conflicts(1, Style::colored());
    assert_eq!(strip_ansi(&dry_colored), dry_plain);

    let drop_plain = render_stash_drop(0, "deadbeef0011", Style::plain());
    let drop_colored = render_stash_drop(0, "deadbeef0011", Style::colored());
    assert_eq!(strip_ansi(&drop_colored), drop_plain);
}
