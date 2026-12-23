//! Path prefix helpers for working-copy tree operations.

use std::collections::BTreeSet;

pub(super) fn path_at_or_below(prefixes: &BTreeSet<Vec<u8>>, path: &[u8]) -> bool {
    if prefixes.is_empty() {
        return false;
    }
    if prefixes.contains(path) {
        return true;
    }
    for (i, &b) in path.iter().enumerate() {
        if b == b'/' {
            if let Some(anc) = path.get(..i) {
                if prefixes.contains(anc) {
                    return true;
                }
            }
        }
    }
    false
}

/// `prefix/name`, or `name` at the root.
pub fn join(prefix: &[u8], name: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(prefix.len().saturating_add(name.len()).saturating_add(1));
    if !prefix.is_empty() {
        p.extend_from_slice(prefix);
        p.push(b'/');
    }
    p.extend_from_slice(name);
    p
}
