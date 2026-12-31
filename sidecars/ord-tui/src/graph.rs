//! Pure DAG lane layout for rendering revision log graphs in the TUI.

use crate::model::LogRevision;

/// Semantic kind of a revision node in the TUI log DAG.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    /// Current working-copy revision (`@`).
    WorkingCopy,
    /// Non-working-copy revision with unresolved conflicts (`×`).
    Conflicted,
    /// Non-working-copy, non-conflicted revision created by an agent run (`◆`).
    Agent,
    /// Regular human/device revision (`○`).
    Regular,
}

/// One column cell in a rendered DAG graph prefix row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GraphCell {
    /// The revision's own node glyph in `lane`.
    Node {
        lane: usize,
        kind: NodeKind,
        has_conflict: bool,
    },
    /// A vertical pass-through lane connector (`│`) in `lane`.
    PassThrough { lane: usize },
}

/// Structured per-column graph prefix for a single revision row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GraphRow {
    pub cells: Vec<GraphCell>,
}

/// Computes a structured per-column graph prefix for each revision row.
pub fn render_graph_prefixes(revisions: &[LogRevision]) -> Vec<GraphRow> {
    let mut active_lanes: Vec<String> = Vec::new();
    let mut prefixes = Vec::with_capacity(revisions.len());

    for rev in revisions {
        let lane = match active_lanes.iter().position(|id| id == &rev.revision) {
            Some(idx) => idx,
            None => {
                active_lanes.push(rev.revision.clone());
                active_lanes.len().saturating_sub(1)
            }
        };

        let kind = if rev.working_copy {
            NodeKind::WorkingCopy
        } else if rev.has_conflict {
            NodeKind::Conflicted
        } else if rev.agent_run.is_some() {
            NodeKind::Agent
        } else {
            NodeKind::Regular
        };

        let mut cells = Vec::with_capacity(active_lanes.len());
        for col in 0..active_lanes.len() {
            if col == lane {
                cells.push(GraphCell::Node {
                    lane: col,
                    kind,
                    has_conflict: rev.has_conflict,
                });
            } else {
                cells.push(GraphCell::PassThrough { lane: col });
            }
        }
        prefixes.push(GraphRow { cells });

        let parents = if !rev.effective_parents.is_empty() {
            &rev.effective_parents
        } else {
            &rev.parents
        };

        // Replace current lane with first parent, or remove lane if root.
        let mut next_lanes: Vec<String> = Vec::with_capacity(active_lanes.len().saturating_add(1));
        for (col, existing) in active_lanes.iter().enumerate() {
            if col == lane {
                if let Some(first_parent) = parents.first()
                    && !next_lanes.contains(first_parent)
                {
                    next_lanes.push(first_parent.clone());
                }
                for extra_parent in parents.iter().skip(1) {
                    if !next_lanes.contains(extra_parent) {
                        next_lanes.push(extra_parent.clone());
                    }
                }
            } else if existing != &rev.revision && !next_lanes.contains(existing) {
                next_lanes.push(existing.clone());
            }
        }
        active_lanes = next_lanes;
    }

    prefixes
}
