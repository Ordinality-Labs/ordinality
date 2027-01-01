//! Incremental tree-intrinsic portability check for newly added [`WcRecords`] paths.

use std::collections::HashSet;

use super::{components, windows_name_problem, SiblingTracker};

/// Incremental check over newly added tracked paths in `added` (all already
/// present in `records` with `rec.state.entry_ref().is_some()`) for
/// tree-intrinsic portability issues: empty / leading-slash paths,
/// [`windows_name_problem`], or sibling [`super::Problem::CaseClash`] under any
/// touched parent directory.
///
/// Inspects only `added` and the direct siblings of their parent directories
/// in `records` using O(log N) subtree jumps.
pub(crate) fn has_intrinsic_portability_issue_for_added(
    added: &[&[u8]],
    records: &crate::wc::state::WcRecords,
) -> bool {
    if added.is_empty() {
        return false;
    }

    let mut touched_parents: HashSet<&[u8]> = HashSet::new();
    let mut checked_names: HashSet<&[u8]> = HashSet::new();
    for &path in added {
        if path.is_empty() || path.starts_with(b"/") {
            return true;
        }
        for (parent, name, _) in components(path) {
            if checked_names.insert(name) && windows_name_problem(name).is_some() {
                return true;
            }
            touched_parents.insert(parent);
        }
    }

    let mut tracker = SiblingTracker::new();
    for parent in touched_parents {
        tracker.clear();
        let (mut idx, end_idx, prefix_len) = if parent.is_empty() {
            (0, records.len(), 0usize)
        } else {
            let range = records.descendant_indices(parent);
            (range.start, range.end, parent.len().saturating_add(1))
        };

        while idx < end_idx {
            let Some((key, rec)) = records.get_index(idx) else {
                break;
            };
            if rec.state.entry_ref().is_none() {
                idx = idx.saturating_add(1);
                continue;
            }
            let Some(rest) = key.get(prefix_len..) else {
                break;
            };
            if let Some(slash) = rest.iter().position(|&b| b == b'/') {
                if parent.is_empty() && slash == 0 {
                    return true;
                }
                if let Some(name) = rest.get(..slash)
                    && tracker.register(name)
                {
                    return true;
                }
                let child_end = prefix_len.saturating_add(slash);
                if let Some(child_prefix) = key.get(..child_end) {
                    idx = records.partition_point_after_prefix(
                        child_prefix,
                        idx.saturating_add(1),
                        end_idx,
                    );
                } else {
                    idx = idx.saturating_add(1);
                }
            } else {
                if tracker.register(rest) {
                    return true;
                }
                idx = idx.saturating_add(1);
            }
        }
    }

    false
}
