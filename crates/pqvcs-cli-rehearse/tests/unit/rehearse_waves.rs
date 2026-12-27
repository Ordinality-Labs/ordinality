use pqvcs_cli_rehearse::rehearse::graph;
use pqvcs_cli_rehearse::rehearse::pairs_types::{CandidateRow, CandidateState, PairRow};
use pqvcs_cli_rehearse::rehearse::pairs_types::{ConflictInfo, PairClass};
use pqvcs_cli_rehearse::rehearse::plan_types::{
    ConflictGraph, ExcludedCandidate, GroupBudget, GroupReport, WavePlan, WaveRow,
};
use pqvcs_cli_rehearse::rehearse::types::{Source, State};
use pqvcs_cli_rehearse::rehearse::waves::{assign, GREEDY_RULE};

fn cand(name: &str, availability: State, state: CandidateState) -> CandidateRow {
    CandidateRow {
        source: Source::GitRef,
        name: name.to_owned(),
        head: Some("a".repeat(40)),
        availability,
        state,
        reason: (state != CandidateState::Rehearsed).then(|| "excluded".to_owned()),
        conflicts: Vec::new(),
    }
}

fn empty_groups() -> GroupReport {
    GroupReport {
        budget: GroupBudget {
            group_size: 3,
            orders_limit: None,
            max_groups: 512,
        },
        simulated: Vec::new(),
        skipped_groups: Vec::new(),
    }
}

#[test]
fn reproduces_real_conflict_vs_file_overlap_wave_split() {
    // 8 candidates all touching the same file:
    // - Under file-overlap alone: clique of 8 -> 8 waves.
    // - Under real conflicts: only a 4-clique (0,1,2,3) conflicts -> 4 waves.
    let candidates: Vec<CandidateRow> = (0..8)
        .map(|i| {
            cand(
                &format!("refs/heads/pr-{i}"),
                State::Available,
                CandidateState::Rehearsed,
            )
        })
        .collect();
    let mut pairs = Vec::new();
    for a in 0..8usize {
        for b in (a + 1)..8usize {
            let is_conflict = a < 4 && b < 4;
            pairs.push(PairRow {
                a,
                b,
                class: if is_conflict {
                    PairClass::Conflict
                } else {
                    PairClass::CleanOverlap
                },
                shared_paths: vec!["crates/pqvcs-cli/src/commands/agent.rs".to_owned()],
                conflicts: if is_conflict {
                    vec![ConflictInfo {
                        path: "crates/pqvcs-cli/src/commands/agent.rs".to_owned(),
                        kind: "content",
                    }]
                } else {
                    Vec::new()
                },
                error: None,
            });
        }
    }
    let g: ConflictGraph = graph::build(&candidates, &pairs, &empty_groups());
    let plan: WavePlan = assign(&candidates, &pairs, &g);
    let waves: &[WaveRow] = &plan.waves;
    assert_eq!(plan.real_conflict_waves, 4);
    assert_eq!(plan.file_overlap_waves, 8);
    assert_eq!(plan.rule, GREEDY_RULE);
    assert!(plan.note.contains("deterministic"));
    assert!(plan.note.contains("not globally optimal"));
    // Every placement has a one-line explanation.
    for wave in waves {
        for member in &wave.members {
            assert!(!member.explanation.is_empty());
            assert!(!member.explanation.contains('\n'));
        }
    }
    assert!(plan.waves[1].members[0]
        .explanation
        .contains("crates/pqvcs-cli/src/commands/agent.rs"));
}

#[test]
fn excludes_unavailable_and_base_conflicting_candidates_from_all_waves() {
    let candidates = vec![
        cand("refs/heads/ok", State::Available, CandidateState::Rehearsed),
        cand(
            "refs/heads/stale",
            State::Available,
            CandidateState::ConflictsWithBase,
        ),
        cand(
            "refs/heads/missing",
            State::MissingObjects,
            CandidateState::Unavailable,
        ),
    ];
    let g = graph::build(&candidates, &[], &empty_groups());
    let plan = assign(&candidates, &[], &g);
    let excluded: &[ExcludedCandidate] = &plan.excluded;
    assert_eq!(plan.real_conflict_waves, 1);
    assert_eq!(plan.waves[0].members.len(), 1);
    assert_eq!(plan.waves[0].members[0].index, 0);
    assert_eq!(excluded.len(), 2);
    assert_eq!(excluded[0].index, 1);
    assert_eq!(excluded[0].state, CandidateState::ConflictsWithBase);
    assert_eq!(excluded[1].index, 2);
    assert_eq!(excluded[1].state, CandidateState::Unavailable);
}
