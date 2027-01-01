//! Incremental portability checks directly over [`WcRecords`] + `entry_delta`
//! without materializing [`crate::wc::state::FlatEntries`].

use std::collections::BTreeMap;
use std::ops::Bound;
use std::path::Path;

use crate::wc::state::{Entry, FlatEntries, WcRecords};

use super::{portability_warnings_for_added_with, Problem};

/// Collects the sorted, deduplicated direct child component names under
/// `parent` from arena-backed [`FlatEntries`] using O(log N) binary-search
/// jumps over deeper subtrees.
fn collect_direct_children<'a>(entries: &'a FlatEntries, parent: &[u8], out: &mut Vec<&'a [u8]>) {
    out.clear();
    let (mut idx, end_idx, prefix_len) = if parent.is_empty() {
        (0, entries.len(), 0usize)
    } else {
        let range = entries.descendant_indices(parent);
        (range.start, range.end, parent.len().saturating_add(1))
    };

    while idx < end_idx {
        let Some((key, _)) = entries.get_index(idx) else {
            break;
        };
        let Some(rest) = key.get(prefix_len..) else {
            break;
        };
        if let Some(slash) = rest.iter().position(|&b| b == b'/') {
            if parent.is_empty() && slash == 0 {
                push_direct_child_from_rest(parent, rest, out);
                idx = idx.saturating_add(1);
                continue;
            }
            if let Some(name) = rest.get(..slash) {
                out.push(name);
            }
            let child_end = prefix_len.saturating_add(slash);
            if let Some(child_prefix) = key.get(..child_end) {
                idx = entries.partition_point_after_prefix(
                    child_prefix,
                    idx.saturating_add(1),
                    end_idx,
                );
            } else {
                idx = idx.saturating_add(1);
            }
        } else {
            out.push(rest);
            idx = idx.saturating_add(1);
        }
    }

    out.sort_unstable();
    out.dedup();
}

/// Incremental Portability_Warnings for paths newly added in `entries`,
/// inspecting only `added` and their direct siblings in `entries` without
/// holding both `old` and `new` maps at once (Requirements 10.1, 10.2, 10.9).
pub fn portability_warnings_for_added<'a>(
    root: &Path,
    added: &[&'a [u8]],
    entries: &FlatEntries,
) -> Vec<(&'a [u8], Problem)> {
    portability_warnings_for_added_with(root, added, |parent, siblings| {
        collect_direct_children(entries, parent, siblings);
    })
}

/// Pushes direct child component names extracted from `rest` (the suffix of a
/// path after `parent/`).
#[inline]
fn push_direct_child_from_rest<'a>(parent: &[u8], rest: &'a [u8], out: &mut Vec<&'a [u8]>) {
    if let Some(slash) = rest.iter().position(|&b| b == b'/') {
        if parent.is_empty() && slash == 0 {
            out.push(b"");
            if let Some(after_slash) = rest.get(1..) {
                let next_name = match after_slash.iter().position(|&b| b == b'/') {
                    Some(next_slash) => after_slash.get(..next_slash).unwrap_or_default(),
                    None => after_slash,
                };
                out.push(next_name);
            }
            return;
        }
        if let Some(name) = rest.get(..slash) {
            out.push(name);
        }
    } else {
        out.push(rest);
    }
}

/// Collects the sorted, deduplicated direct child component names under
/// `parent` from [`WcRecords`] overlaid with `entry_delta` using O(log N)
/// binary-search jumps over unchanged subtrees.
fn collect_direct_children_from_records<'a>(
    records: &'a WcRecords,
    entry_delta: &'a BTreeMap<Vec<u8>, Option<Entry>>,
    parent: &[u8],
    out: &mut Vec<&'a [u8]>,
) {
    out.clear();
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
        if rec.state.entry_ref().is_none() || matches!(entry_delta.get(key), Some(None)) {
            idx = idx.saturating_add(1);
            continue;
        }
        let Some(rest) = key.get(prefix_len..) else {
            break;
        };
        if let Some(slash) = rest.iter().position(|&b| b == b'/') {
            if parent.is_empty() && slash == 0 {
                push_direct_child_from_rest(parent, rest, out);
                idx = idx.saturating_add(1);
                continue;
            }
            if let Some(name) = rest.get(..slash) {
                out.push(name);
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
            out.push(rest);
            idx = idx.saturating_add(1);
        }
    }

    if !entry_delta.is_empty() {
        if parent.is_empty() {
            for (key, change) in entry_delta {
                if change.is_some() {
                    push_direct_child_from_rest(parent, key.as_slice(), out);
                }
            }
        } else {
            let mut lo = Vec::with_capacity(parent.len().saturating_add(1));
            lo.extend_from_slice(parent);
            lo.push(b'/');
            let mut hi = Vec::with_capacity(parent.len().saturating_add(1));
            hi.extend_from_slice(parent);
            hi.push(b'0');
            for (key, change) in entry_delta.range::<[u8], _>((
                Bound::Included(lo.as_slice()),
                Bound::Excluded(hi.as_slice()),
            )) {
                if change.is_some()
                    && let Some(rest) = key.get(prefix_len..)
                {
                    push_direct_child_from_rest(parent, rest, out);
                }
            }
        }
    }

    out.sort_unstable();
    out.dedup();
}

/// Incremental Portability_Warnings for paths newly added in `records` overlaid
/// with `entry_delta`, querying direct siblings directly from `WcRecords` and
/// `entry_delta` without materializing [`crate::wc::state::FlatEntries`].
pub fn portability_warnings_for_added_from_records<'a>(
    root: &Path,
    added: &[&'a [u8]],
    records: &WcRecords,
    entry_delta: &BTreeMap<Vec<u8>, Option<Entry>>,
) -> Vec<(&'a [u8], Problem)> {
    portability_warnings_for_added_with(root, added, |parent, siblings| {
        collect_direct_children_from_records(records, entry_delta, parent, siblings);
    })
}
