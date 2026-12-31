//! Unit tests for structured DAG lane layout in `crate::graph`.

use crate::graph::{render_graph_prefixes, GraphCell, NodeKind};
use crate::model::LogRevision;

fn make_rev(
    id: &str,
    parents: &[&str],
    working_copy: bool,
    has_conflict: bool,
    agent_run: Option<&str>,
) -> LogRevision {
    LogRevision {
        change_id: format!("chg-{id}"),
        revision: id.to_owned(),
        parents: parents.iter().map(|s| (*s).to_owned()).collect(),
        effective_parents: parents.iter().map(|s| (*s).to_owned()).collect(),
        time: 0,
        timestamp: String::new(),
        signer: String::new(),
        agent_run: agent_run.map(str::to_owned),
        tag: None,
        description: String::new(),
        working_copy,
        has_conflict,
        branches: Vec::new(),
        remotes: Vec::new(),
        tags: Vec::new(),
    }
}

#[test]
fn renders_linear_and_branching_graph_prefixes() {
    let revs = vec![
        make_rev("r3", &["r2", "r1"], true, false, None),
        make_rev("r2", &["r0"], false, true, None),
        make_rev("r1", &["r0"], false, false, None),
        make_rev("r0", &[], false, false, None),
    ];
    let prefixes = render_graph_prefixes(&revs);
    assert_eq!(prefixes.len(), 4);
    assert_eq!(
        prefixes[0].cells,
        vec![GraphCell::Node {
            lane: 0,
            kind: NodeKind::WorkingCopy,
            has_conflict: false,
        }]
    );
    assert_eq!(
        prefixes[1].cells,
        vec![
            GraphCell::Node {
                lane: 0,
                kind: NodeKind::Conflicted,
                has_conflict: true,
            },
            GraphCell::PassThrough { lane: 1 },
        ]
    );
    assert_eq!(
        prefixes[2].cells,
        vec![
            GraphCell::PassThrough { lane: 0 },
            GraphCell::Node {
                lane: 1,
                kind: NodeKind::Regular,
                has_conflict: false,
            },
        ]
    );
    assert_eq!(
        prefixes[3].cells,
        vec![GraphCell::Node {
            lane: 0,
            kind: NodeKind::Regular,
            has_conflict: false,
        }]
    );
}

#[test]
fn node_kind_precedence_for_working_copy_conflict_and_agent() {
    let revs = vec![
        make_rev("r4", &["r3"], true, true, Some("run-wc")),
        make_rev("r3", &["r2"], false, true, Some("run-conflict")),
        make_rev("r2", &["r1"], false, false, Some("run-agent")),
        make_rev("r1", &[], false, false, None),
    ];

    let rows = render_graph_prefixes(&revs);
    assert_eq!(rows.len(), 4);
    assert_eq!(
        rows[0].cells,
        vec![GraphCell::Node {
            lane: 0,
            kind: NodeKind::WorkingCopy,
            has_conflict: true,
        }]
    );
    assert_eq!(
        rows[1].cells,
        vec![GraphCell::Node {
            lane: 0,
            kind: NodeKind::Conflicted,
            has_conflict: true,
        }]
    );
    assert_eq!(
        rows[2].cells,
        vec![GraphCell::Node {
            lane: 0,
            kind: NodeKind::Agent,
            has_conflict: false,
        }]
    );
    assert_eq!(
        rows[3].cells,
        vec![GraphCell::Node {
            lane: 0,
            kind: NodeKind::Regular,
            has_conflict: false,
        }]
    );
}

#[test]
fn assigns_seven_distinct_lane_indices_for_wide_fanout() {
    let revs = vec![
        make_rev(
            "tip",
            &["p0", "p1", "p2", "p3", "p4", "p5", "p6"],
            true,
            false,
            None,
        ),
        make_rev("p6", &[], false, false, None),
        make_rev("p5", &[], false, false, Some("run-5")),
    ];

    let rows = render_graph_prefixes(&revs);
    assert_eq!(rows.len(), 3);
    // Row 1 ("p6") sits in lane 6 with pass-through lanes 0..=5.
    assert_eq!(rows[1].cells.len(), 7);
    for (col, cell) in rows[1].cells.iter().enumerate().take(6) {
        assert_eq!(*cell, GraphCell::PassThrough { lane: col });
    }
    assert_eq!(
        rows[1].cells[6],
        GraphCell::Node {
            lane: 6,
            kind: NodeKind::Regular,
            has_conflict: false,
        }
    );

    // Row 2 ("p5") sits in lane 5 with pass-through lanes 0..=4 and Agent kind.
    assert_eq!(rows[2].cells.len(), 6);
    assert_eq!(
        rows[2].cells[5],
        GraphCell::Node {
            lane: 5,
            kind: NodeKind::Agent,
            has_conflict: false,
        }
    );
}
