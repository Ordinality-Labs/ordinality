use pqvcs_cli_rehearse::rehearse::pairs_matrix::render;
use pqvcs_cli_rehearse::rehearse::pairs_types::{BasePin, Completion, ConflictInfo, PairRow};
use pqvcs_cli_rehearse::rehearse::pairs_types::{
    CandidateRow, CandidateState, PairClass, Rehearsal,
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

fn candidate(name: &str, state: CandidateState) -> CandidateRow {
    CandidateRow {
        source: Source::GitRef,
        name: name.to_owned(),
        head: Some("1111111111111111111111111111111111111111".to_owned()),
        availability: State::Available,
        state,
        reason: None,
        conflicts: vec![],
    }
}

fn sample_rehearsal() -> Rehearsal {
    Rehearsal {
        base: BasePin {
            head: "sha384:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            tree: "sha384:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
        },
        completion: Completion::Complete,
        cap_bytes: 64 << 20,
        candidates: vec![
            candidate("refs/heads/f1", CandidateState::Rehearsed),
            candidate("refs/heads/f2", CandidateState::Rehearsed),
            candidate("refs/heads/f3", CandidateState::Rehearsed),
            candidate("refs/heads/f4", CandidateState::Rehearsed),
            CandidateRow {
                source: Source::GitRef,
                name: "refs/heads/stale".to_owned(),
                head: Some("2222222222222222222222222222222222222222".to_owned()),
                availability: State::Available,
                state: CandidateState::ConflictsWithBase,
                reason: None,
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
                class: PairClass::CleanOverlap,
                shared_paths: vec!["a.txt".to_owned()],
                conflicts: vec![],
                error: None,
            },
            PairRow {
                a: 0,
                b: 2,
                class: PairClass::CleanDisjoint,
                shared_paths: vec![],
                conflicts: vec![],
                error: None,
            },
            PairRow {
                a: 0,
                b: 3,
                class: PairClass::Conflict,
                shared_paths: vec!["a.txt".to_owned()],
                conflicts: vec![ConflictInfo {
                    path: "a.txt".to_owned(),
                    kind: "content",
                }],
                error: None,
            },
            PairRow {
                a: 1,
                b: 2,
                class: PairClass::Error,
                shared_paths: vec![],
                conflicts: vec![],
                error: Some("overlay read failed".to_owned()),
            },
            PairRow {
                a: 1,
                b: 3,
                class: PairClass::CleanOverlap,
                shared_paths: vec!["a.txt".to_owned()],
                conflicts: vec![],
                error: None,
            },
            PairRow {
                a: 2,
                b: 3,
                class: PairClass::CleanDisjoint,
                shared_paths: vec![],
                conflicts: vec![],
                error: None,
            },
        ],
        groups: None,
        graph: None,
        waves: None,
    }
}

#[test]
fn matrix_is_symmetric_has_legend_key_and_details() {
    let rehearsal = sample_rehearsal();
    let plain = render(&rehearsal, Style::plain());
    assert!(!plain.as_bytes().contains(&0x1b), "{plain}");
    assert!(plain.contains("   1 2 3 4\n"), "{plain}");
    assert!(plain.contains("1  - ~ . X\n"), "{plain}");
    assert!(plain.contains("2  ~ - ! ~\n"), "{plain}");
    assert!(plain.contains("3  . ! - .\n"), "{plain}");
    assert!(plain.contains("4  X ~ . -\n"), "{plain}");
    assert!(
        plain.contains("legend: . clean-disjoint  ~ clean-overlap  X conflict  ! error  - self\n"),
        "{plain}"
    );
    assert!(plain.contains("  1  git-ref:refs/heads/f1\n"), "{plain}");
    assert!(plain.contains("  4  git-ref:refs/heads/f4\n"), "{plain}");
    assert!(plain.contains("conflicts-with-base git-ref:refs/heads/stale"));
    assert!(plain.contains("    conflict a.txt (content)"));
    assert!(plain.contains("    shared a.txt"));
    assert!(plain.contains("    error: overlay read failed"));

    let colored = render(&rehearsal, Style::colored());
    assert!(colored.as_bytes().contains(&0x1b));
    assert_eq!(strip_ansi(&colored), plain);
}

#[test]
fn matrix_handles_incomplete_unattempted_pairs_and_empty_rehearsed() {
    let mut rehearsal = sample_rehearsal();
    rehearsal.pairs.retain(|p| !(p.a == 2 && p.b == 3));
    rehearsal.completion = Completion::Incomplete("overlay cap reached".to_owned());
    let plain = render(&rehearsal, Style::plain());
    assert!(plain.contains("3  . ! - ?\n"), "{plain}");
    assert!(plain.contains("4  X ~ ? -\n"), "{plain}");
    assert!(plain.contains("? not-run\n"), "{plain}");
    assert!(
        plain.contains("INCOMPLETE: overlay cap reached\n"),
        "{plain}"
    );

    rehearsal.candidates.clear();
    rehearsal.pairs.clear();
    let empty = render(&rehearsal, Style::plain());
    assert!(empty.contains("(no rehearsed candidates)"), "{empty}");
}

#[test]
fn matrix_handles_max_limit_1024_candidates_with_consistent_alignment() {
    let n = 1024usize;
    let candidates: Vec<CandidateRow> = (0..n)
        .map(|i| candidate(&format!("refs/heads/b{i:04}"), CandidateState::Rehearsed))
        .collect();
    let rehearsal = Rehearsal {
        base: BasePin {
            head: "sha384:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            tree: "sha384:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
        },
        completion: Completion::Incomplete("truncated for test".to_owned()),
        cap_bytes: 64 << 20,
        candidates,
        pairs: vec![PairRow {
            a: 0,
            b: 1023,
            class: PairClass::Conflict,
            shared_paths: vec!["x.txt".to_owned()],
            conflicts: vec![ConflictInfo {
                path: "x.txt".to_owned(),
                kind: "content",
            }],
            error: None,
        }],
        groups: None,
        graph: None,
        waves: None,
    };

    let plain = render(&rehearsal, Style::plain());
    let lines: Vec<&str> = plain.lines().collect();
    // Line 0: base header, Line 1: column header, Lines 2..=1025: 1024 matrix rows.
    let header_len = lines[1].len();
    assert_eq!(lines[2].len(), header_len);
    assert_eq!(lines[1025].len(), header_len);
    assert!(lines[1].ends_with(" 1024"));
    assert!(lines[2].starts_with("   1     -"));
    assert!(lines[2].ends_with("    X"));
    assert!(lines[1025].starts_with("1024     X"));
    assert!(lines[1025].ends_with("    -"));
}
