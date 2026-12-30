//! Pure DAG lane layout for rendering revision log graphs in the TUI.

use crate::model::LogRevision;

/// Computes an ASCII/Unicode graph prefix string for each revision row.
pub fn render_graph_prefixes(revisions: &[LogRevision]) -> Vec<String> {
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

        let glyph = if rev.working_copy {
            '@'
        } else if rev.has_conflict {
            'x'
        } else {
            'o'
        };

        let mut line = String::new();
        for col in 0..active_lanes.len() {
            if col == lane {
                line.push(glyph);
            } else {
                line.push('│');
            }
            line.push(' ');
        }
        prefixes.push(line);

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

#[cfg(test)]
mod tests {
    use super::{render_graph_prefixes, LogRevision};

    fn rev(id: &str, parents: &[&str], wc: bool, conflict: bool) -> LogRevision {
        LogRevision {
            change_id: format!("chg-{id}"),
            revision: id.to_owned(),
            parents: parents.iter().map(|s| (*s).to_owned()).collect(),
            effective_parents: parents.iter().map(|s| (*s).to_owned()).collect(),
            time: 0,
            timestamp: String::new(),
            signer: String::new(),
            agent_run: None,
            tag: None,
            description: String::new(),
            working_copy: wc,
            has_conflict: conflict,
            branches: Vec::new(),
            remotes: Vec::new(),
            tags: Vec::new(),
        }
    }

    #[test]
    fn renders_linear_and_branching_graph_prefixes() {
        let revs = vec![
            rev("r3", &["r2", "r1"], true, false),
            rev("r2", &["r0"], false, true),
            rev("r1", &["r0"], false, false),
            rev("r0", &[], false, false),
        ];
        let prefixes = render_graph_prefixes(&revs);
        assert_eq!(prefixes.len(), 4);
        assert!(prefixes[0].starts_with('@'));
        assert!(prefixes[1].starts_with('x'));
        assert!(prefixes[2].contains('o'));
        assert!(prefixes[3].starts_with('o'));
    }
}
