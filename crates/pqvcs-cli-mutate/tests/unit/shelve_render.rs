use pqvcs_cli_engine::commands::shelve_store::ShelfManifest;
use pqvcs_cli_mutate::commands::shelve::render::{
    render_shelve_apply_or_pop, render_shelve_drop, render_shelve_dry_run_conflicts,
    render_shelve_list, render_shelve_push, render_shelve_show_header, ShelveListRow,
};
use pqvcs_cli_runtime::term::{Style, TimeFormat};
use pqvcs_kernel::hash::ObjectId;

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

fn fake_manifest() -> ShelfManifest {
    let id = ObjectId::parse(&format!("sha384:{}", "a".repeat(96))).unwrap();
    ShelfManifest {
        name: "feature-wip".to_owned(),
        message: Some("msg \x1b[31mred\x1b[0m".to_owned()),
        created_at: 1_700_000_000_000,
        base_tree: id.clone(),
        shelf_tree: id,
        paths: Some(vec!["src/a.rs".to_owned(), "src/b\x1b[32m.rs".to_owned()]),
    }
}

#[test]
fn shelve_list_and_show_headers_match_plain_and_escape_controls() {
    let manifest = fake_manifest();
    let now = 1_700_000_060_000u64;
    let rows = [ShelveListRow {
        shelf: &manifest,
        file_count: 2,
    }];

    for time_mode in [TimeFormat::Utc, TimeFormat::Relative] {
        let plain = render_shelve_list(&rows, Style::plain(), time_mode, now);
        let colored = render_shelve_list(&rows, Style::colored(), time_mode, now);
        assert!(colored.contains('\x1b'));
        assert!(!plain.contains('\x1b'));
        assert_eq!(strip_ansi(&colored), plain);
        assert!(plain.contains("feature-wip"));
        assert!(plain.contains("2 files"));
        assert!(!colored.contains("\x1b[31mred"));
    }

    let empty_plain = render_shelve_list(&[], Style::plain(), TimeFormat::Utc, now);
    let empty_colored = render_shelve_list(&[], Style::colored(), TimeFormat::Utc, now);
    assert_eq!(empty_plain, "no shelves\n");
    assert!(empty_colored.contains('\x1b'));
    assert_eq!(strip_ansi(&empty_colored), empty_plain);

    let mut plain_hdr = String::new();
    let mut colored_hdr = String::new();
    render_shelve_show_header(
        &mut plain_hdr,
        &manifest,
        Style::plain(),
        TimeFormat::Utc,
        now,
    );
    render_shelve_show_header(
        &mut colored_hdr,
        &manifest,
        Style::colored(),
        TimeFormat::Utc,
        now,
    );
    assert!(colored_hdr.contains('\x1b'));
    assert!(!plain_hdr.contains('\x1b'));
    assert_eq!(strip_ansi(&colored_hdr), plain_hdr);
    assert!(plain_hdr.contains("Shelf:   feature-wip"));
    assert!(plain_hdr.contains("Created: "));
    assert!(plain_hdr.contains("Message: "));
    assert!(plain_hdr.contains("Paths:   src/a.rs, "));
    assert!(!colored_hdr.contains("\x1b[32m.rs"));
}

#[test]
fn shelve_mutations_match_plain() {
    let push_plain = render_shelve_push("wip", Some("desc"), Style::plain());
    let push_colored = render_shelve_push("wip", Some("desc"), Style::colored());
    assert_eq!(strip_ansi(&push_colored), push_plain);
    assert_eq!(push_plain, "shelved wip: desc\n");

    let conflicts = vec!["a.txt".to_owned(), "b.txt".to_owned()];
    let pop_plain = render_shelve_apply_or_pop("wip", false, true, &conflicts, Style::plain());
    let pop_colored = render_shelve_apply_or_pop("wip", false, true, &conflicts, Style::colored());
    assert_eq!(strip_ansi(&pop_colored), pop_plain);
    assert!(pop_plain.contains("conflicts in 2 paths:"));
    assert!(pop_plain.contains("kept shelf wip because conflicts occurred"));

    let apply_plain = render_shelve_apply_or_pop("wip", false, false, &conflicts, Style::plain());
    let apply_colored =
        render_shelve_apply_or_pop("wip", false, false, &conflicts, Style::colored());
    assert_eq!(strip_ansi(&apply_colored), apply_plain);
    assert!(apply_plain.contains("run 'ord resolve' to resolve conflicts"));

    let mut dry_plain = String::new();
    let mut dry_colored = String::new();
    render_shelve_dry_run_conflicts(&mut dry_plain, &conflicts, Style::plain());
    render_shelve_dry_run_conflicts(&mut dry_colored, &conflicts, Style::colored());
    assert_eq!(strip_ansi(&dry_colored), dry_plain);

    for dry in [false, true] {
        let drop_plain = render_shelve_drop("wip", dry, Style::plain());
        let drop_colored = render_shelve_drop("wip", dry, Style::colored());
        assert_eq!(strip_ansi(&drop_colored), drop_plain);
    }
}
