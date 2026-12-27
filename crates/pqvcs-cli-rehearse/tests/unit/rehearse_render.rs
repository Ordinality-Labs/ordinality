use pqvcs_cli_rehearse::rehearse::render::text;
use pqvcs_cli_rehearse::rehearse::types::{Candidate, Inventory, State};
use pqvcs_cli_rehearse::rehearse::types::{Probe, Source};
use pqvcs_cli_runtime::term::Style;

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if c == 'm' {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[test]
fn inventory_text_plain_matches_legacy_and_colored_strips_cleanly() {
    let listing = Inventory {
        limit: 2,
        total: 3,
        candidates: vec![
            Candidate {
                source: Source::OrdBranch,
                name: "main".to_owned(),
                probe: Probe::available(
                    "sha384:0123456789abcdef0000".to_owned(),
                    Some("sha384:fedcba98765432100000".to_owned()),
                ),
            },
            Candidate {
                source: Source::GitRef,
                name: "refs/heads/bad".to_owned(),
                probe: Probe::refused(
                    State::Unreadable,
                    None,
                    "permission denied",
                    Some("fix permissions".to_owned()),
                ),
            },
        ],
    };

    let plain = text(&listing, Style::plain());
    assert!(!plain.as_bytes().contains(&0x1b));
    assert_eq!(
        plain,
        concat!(
            "available        ord-branch main  head sha384:0123456789ab  base sha384:fedcba987654\n",
            "unreadable       git-ref    refs/heads/bad  head -  base -\n",
            "    why: permission denied\n",
            "    next: fix permissions\n",
            "2 candidate(s) listed\n",
            "truncated: 1 more candidate(s) not listed; the limit is 2\n",
        )
    );

    let colored = text(&listing, Style::colored());
    assert!(colored.as_bytes().contains(&0x1b));
    assert!(colored.contains("\x1b[1;32mavailable\x1b[0m"));
    assert!(colored.contains("\x1b[1;31munreadable\x1b[0m"));
    assert!(colored.contains("\x1b[1;33mtruncated:\x1b[0m"));
    assert_eq!(strip_ansi(&colored), plain);
}
