use pqvcs_cli_rehearse::rehearse::pairs_export::{render_dot, render_mermaid};
use pqvcs_cli_rehearse::rehearse::pairs_types::{BasePin, Completion, ConflictInfo};
use pqvcs_cli_rehearse::rehearse::pairs_types::{
    CandidateRow, CandidateState, PairClass, PairRow, Rehearsal,
};
use pqvcs_cli_rehearse::rehearse::types::{Source, State};

fn sample_rehearsal() -> Rehearsal {
    Rehearsal {
        base: BasePin {
            head: "sha384:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            tree: "sha384:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
        },
        completion: Completion::Complete,
        cap_bytes: 64 << 20,
        candidates: vec![
            CandidateRow {
                source: Source::GitRef,
                name: "refs/heads/feat\"1".to_owned(),
                head: Some("1111111111111111111111111111111111111111".to_owned()),
                availability: State::Available,
                state: CandidateState::Rehearsed,
                reason: None,
                conflicts: vec![],
            },
            CandidateRow {
                source: Source::GitRef,
                name: "refs/heads/feat<2>&".to_owned(),
                head: Some("2222222222222222222222222222222222222222".to_owned()),
                availability: State::Available,
                state: CandidateState::Rehearsed,
                reason: None,
                conflicts: vec![],
            },
            CandidateRow {
                source: Source::GitRef,
                name: "refs/heads/clean".to_owned(),
                head: Some("3333333333333333333333333333333333333333".to_owned()),
                availability: State::Available,
                state: CandidateState::Rehearsed,
                reason: None,
                conflicts: vec![],
            },
            CandidateRow {
                source: Source::GitRef,
                name: "refs/heads/stale".to_owned(),
                head: Some("4444444444444444444444444444444444444444".to_owned()),
                availability: State::Available,
                state: CandidateState::ConflictsWithBase,
                reason: None,
                conflicts: vec![ConflictInfo {
                    path: "dir\\a\"b.txt".to_owned(),
                    kind: "content",
                }],
            },
            CandidateRow {
                source: Source::Explicit,
                name: "ghost#1`x`".to_owned(),
                head: None,
                availability: State::MissingObjects,
                state: CandidateState::Unavailable,
                reason: Some("missing \"obj\"\nline2".to_owned()),
                conflicts: vec![],
            },
        ],
        pairs: vec![
            PairRow {
                a: 0,
                b: 1,
                class: PairClass::Conflict,
                shared_paths: vec!["src/a\"b.rs".to_owned()],
                conflicts: vec![ConflictInfo {
                    path: "src/a\"b.rs".to_owned(),
                    kind: "content",
                }],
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
                a: 1,
                b: 2,
                class: PairClass::CleanOverlap,
                shared_paths: vec!["shared<file>.txt".to_owned()],
                conflicts: vec![],
                error: None,
            },
            PairRow {
                a: 0,
                b: 2,
                class: PairClass::Error,
                shared_paths: vec![],
                conflicts: vec![],
                error: Some("err \"boom\" & <fail>\nnext".to_owned()),
            },
        ],
        groups: None,
        graph: None,
        waves: None,
    }
}

#[test]
fn dot_renders_styled_nodes_non_disjoint_edges_and_escapes_labels() {
    let out = render_dot(&sample_rehearsal());
    assert!(!out.as_bytes().contains(&0x1b));
    assert!(out.starts_with("graph ord_rehearse_pairs {\n  rankdir=LR;\n"));
    assert!(out.ends_with("}\n"));
    assert!(
        out.contains(
            "c0 [label=\"git-ref:refs/heads/feat\\\"1\\n[rehearsed]\", shape=box, style=\"rounded,filled\""
        ),
        "{out}"
    );
    assert!(
        out.contains(
            "c3 [label=\"git-ref:refs/heads/stale\\n[conflicts-with-base]\\ndir\\\\a\\\"b.txt (content)\", shape=octagon"
        ),
        "{out}"
    );
    assert!(
        out.contains(
            "c4 [label=\"explicit:ghost#1`x`\\n[unavailable]\\nmissing \\\"obj\\\"\\nline2\", shape=box, style=\"dashed,filled\""
        ),
        "{out}"
    );
    assert!(
        out.contains(
            "c0 -- c1 [label=\"conflict\\nsrc/a\\\"b.rs (content)\", color=\"#dc3545\", style=\"bold\"];"
        ),
        "{out}"
    );
    assert!(
        out.contains(
            "c1 -- c2 [label=\"clean-overlap\\nshared<file>.txt\", color=\"#d97706\", style=\"dashed\"];"
        ),
        "{out}"
    );
    assert!(
        out.contains(
            "c0 -- c2 [label=\"error\\nerr \\\"boom\\\" & <fail>\\nnext\", color=\"#6f42c1\", style=\"dotted\"];"
        ),
        "{out}"
    );
    assert!(!out.contains("clean-disjoint"), "{out}");
}

#[test]
fn mermaid_renders_styled_nodes_non_disjoint_edges_and_escapes_labels() {
    let out = render_mermaid(&sample_rehearsal());
    assert!(!out.as_bytes().contains(&0x1b));
    assert!(out.starts_with("flowchart LR\n"));
    assert!(out.contains("classDef rehearsed"));
    assert!(out.contains("classDef conflictsWithBase"));
    assert!(out.contains("classDef unavailable"));
    assert!(
        out.contains("c0[\"git-ref:refs/heads/feat&quot;1<br/>[rehearsed]\"]"),
        "{out}"
    );
    assert!(
        out.contains("c1[\"git-ref:refs/heads/feat&lt;2&gt;&amp;<br/>[rehearsed]\"]"),
        "{out}"
    );
    assert!(
        out.contains("c3{{\"git-ref:refs/heads/stale<br/>[conflicts-with-base]<br/>dir\\a&quot;b.txt (content)\"}}"),
        "{out}"
    );
    assert!(
        out.contains("c4([\"explicit:ghost&#35;1&#96;x&#96;<br/>[unavailable]<br/>missing &quot;obj&quot;<br/>line2\"])"),
        "{out}"
    );
    assert!(out.contains("class c0 rehearsed"));
    assert!(out.contains("class c3 conflictsWithBase"));
    assert!(out.contains("class c4 unavailable"));
    assert!(
        out.contains("c0 ===|\"conflict<br/>src/a&quot;b.rs (content)\"| c1"),
        "{out}"
    );
    assert!(
        out.contains("c1 -.-|\"clean-overlap<br/>shared&lt;file&gt;.txt\"| c2"),
        "{out}"
    );
    assert!(
        out.contains("c0 ---|\"error<br/>err &quot;boom&quot; &amp; &lt;fail&gt;<br/>next\"| c2"),
        "{out}"
    );
    assert!(!out.contains("clean-disjoint"), "{out}");
}

#[test]
fn empty_rehearsal_produces_valid_empty_graphs() {
    let empty = Rehearsal {
        base: BasePin {
            head: "sha384:aa".to_owned(),
            tree: "sha384:bb".to_owned(),
        },
        completion: Completion::Complete,
        cap_bytes: 0,
        candidates: vec![],
        pairs: vec![],
        groups: None,
        graph: None,
        waves: None,
    };
    assert_eq!(
        render_dot(&empty),
        "graph ord_rehearse_pairs {\n  rankdir=LR;\n}\n"
    );
    assert_eq!(render_mermaid(&empty), "flowchart LR\n");
}
