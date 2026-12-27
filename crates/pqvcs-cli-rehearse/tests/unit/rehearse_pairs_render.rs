use pqvcs_cli_rehearse::rehearse::pairs_render::text;
use pqvcs_cli_rehearse::rehearse::pairs_types::BasePin;
use pqvcs_cli_rehearse::rehearse::pairs_types::{
    CandidateRow, CandidateState, Completion, ConflictInfo, PairClass, PairRow, Rehearsal,
};
use pqvcs_cli_rehearse::rehearse::types::{Source, State};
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
fn pairs_text_plain_matches_legacy_and_colored_strips_cleanly() {
    let rehearsal = Rehearsal {
        base: BasePin {
            head: "sha384:0123456789abcdef0000".to_owned(),
            tree: "sha384:fedcba98765432100000".to_owned(),
        },
        completion: Completion::Incomplete("cap hit".to_owned()),
        cap_bytes: 1 << 20,
        candidates: vec![
            CandidateRow {
                source: Source::GitRef,
                name: "refs/heads/f1".to_owned(),
                head: Some("1111".to_owned()),
                availability: State::Available,
                state: CandidateState::Rehearsed,
                reason: None,
                conflicts: vec![],
            },
            CandidateRow {
                source: Source::GitRef,
                name: "refs/heads/f2".to_owned(),
                head: Some("2222".to_owned()),
                availability: State::Available,
                state: CandidateState::Rehearsed,
                reason: None,
                conflicts: vec![],
            },
            CandidateRow {
                source: Source::GitRef,
                name: "refs/heads/stale".to_owned(),
                head: Some("3333".to_owned()),
                availability: State::Available,
                state: CandidateState::ConflictsWithBase,
                reason: Some("stale branch".to_owned()),
                conflicts: vec![ConflictInfo {
                    path: "a.txt".to_owned(),
                    kind: "content",
                }],
            },
        ],
        pairs: vec![
            PairRow {
                a: 0,
                b: 1,
                class: PairClass::Conflict,
                shared_paths: vec!["a.txt".to_owned()],
                conflicts: vec![ConflictInfo {
                    path: "a.txt".to_owned(),
                    kind: "content",
                }],
                error: None,
            },
            PairRow {
                a: 0,
                b: 1,
                class: PairClass::CleanOverlap,
                shared_paths: vec!["b.txt".to_owned()],
                conflicts: vec![],
                error: None,
            },
        ],
        groups: None,
        graph: None,
        waves: None,
    };

    let plain = text(&rehearsal, Style::plain());
    assert!(!plain.as_bytes().contains(&0x1b));
    assert_eq!(
        plain,
        concat!(
            "base sha384:0123456789ab (tree sha384:fedcba987654)\n",
            "3 candidate(s): 2 rehearsed, 1 conflict with the base, 0 unavailable\n",
            "2 pair(s): 1 conflict, 1 clean overlap (same file, no conflict), 0 clean disjoint, 0 error\n",
            "INCOMPLETE: cap hit\n",
            "conflicts-with-base git-ref:refs/heads/stale\n",
            "    why: stale branch\n",
            "    a.txt (content)\n",
            "conflict git-ref:refs/heads/f1 + git-ref:refs/heads/f2\n",
            "    conflict a.txt (content)\n",
            "clean-overlap git-ref:refs/heads/f1 + git-ref:refs/heads/f2\n",
            "    shared b.txt\n",
        )
    );

    let colored = text(&rehearsal, Style::colored());
    assert!(colored.as_bytes().contains(&0x1b));
    assert!(colored.contains("\x1b[1;33mINCOMPLETE: cap hit\x1b[0m"));
    assert!(colored.contains("\x1b[1;31mconflicts-with-base\x1b[0m"));
    assert!(colored.contains("\x1b[1;31mconflict\x1b[0m"));
    assert!(colored.contains("\x1b[1;33mclean-overlap\x1b[0m"));
    assert_eq!(strip_ansi(&colored), plain);
}
