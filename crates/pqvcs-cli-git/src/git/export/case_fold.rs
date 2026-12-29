use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use super::{escape, ExportReport, GitId, NameFolding};
use crate::git::refs::fold_ref_key;

fn df_collides(a: &[u8], b: &[u8]) -> bool {
    (a.starts_with(b) && a.get(b.len()) == Some(&b'/'))
        || (b.starts_with(a) && b.get(a.len()) == Some(&b'/'))
}

fn case_only_df_collides(a: &[u8], a_folded: &[u8], b: &[u8], b_folded: &[u8]) -> bool {
    df_collides(a_folded, b_folded) && !df_collides(a, b)
}

fn collision_kind(folding: NameFolding) -> &'static str {
    if folding.case {
        "case collision"
    } else {
        "normalization collision"
    }
}

fn backend_description(folding: NameFolding) -> &'static str {
    match (folding.case, folding.normalization.insensitive()) {
        (true, true) => "case- and normalization-insensitive Git files ref backend",
        (true, false) => "case-insensitive Git files ref backend",
        (false, true) => "normalization-insensitive Git files ref backend",
        (false, false) => "Git files ref backend",
    }
}

/// Folded-key index over ref names that preserves insertion order so collision
/// queries return the same earliest winner as a linear scan.
#[derive(Default)]
struct FoldedRefIndex {
    by_folded: BTreeMap<Vec<u8>, Vec<(usize, Vec<u8>)>>,
}

impl FoldedRefIndex {
    fn insert(&mut self, order: usize, name: Vec<u8>, folded: Vec<u8>) {
        self.by_folded
            .entry(folded)
            .or_default()
            .push((order, name));
    }

    fn find_earliest_collision<'a>(
        &'a self,
        name: &[u8],
        folded: &[u8],
        include_exact: bool,
    ) -> Option<&'a [u8]> {
        let mut best: Option<(usize, &'a [u8])> = None;
        let mut consider = |ord: usize, candidate: &'a [u8]| {
            if best.is_none_or(|(best_ord, _)| ord < best_ord) {
                best = Some((ord, candidate));
            }
        };

        if include_exact && let Some(entries) = self.by_folded.get(folded) {
            for (ord, candidate) in entries {
                if candidate.as_slice() != name {
                    consider(*ord, candidate);
                }
            }
        }

        // Ancestor folded prefixes (e.g. `refs/heads/Foo` vs `refs/heads/foo/bar`).
        for (idx, &byte) in folded.iter().enumerate() {
            if byte == b'/'
                && let Some(ancestor) = folded.get(..idx)
                && let Some(entries) = self.by_folded.get(ancestor)
            {
                for (ord, candidate) in entries {
                    if case_only_df_collides(name, folded, candidate, ancestor) {
                        consider(*ord, candidate);
                    }
                }
            }
        }

        // Descendant folded prefixes (e.g. `refs/heads/foo/bar` vs `refs/heads/Foo`).
        // Scan all keys under `folded/` so an exact-case descendant cannot mask
        // a case-only sibling under the same folded prefix.
        let mut prefix = Vec::with_capacity(folded.len().saturating_add(1));
        prefix.extend_from_slice(folded);
        prefix.push(b'/');
        for (cand_folded, entries) in self
            .by_folded
            .range::<[u8], _>((Bound::Included(prefix.as_slice()), Bound::Unbounded))
        {
            if !cand_folded.starts_with(&prefix) {
                break;
            }
            for (ord, candidate) in entries {
                if case_only_df_collides(name, folded, candidate, cand_folded) {
                    consider(*ord, candidate);
                }
            }
        }

        best.map(|(_, candidate)| candidate)
    }
}

pub(super) fn filter_case_colliding_refs(
    branches: &mut BTreeMap<Vec<u8>, Option<GitId>>,
    deletions: &BTreeSet<Vec<u8>>,
    report: &mut ExportReport,
    folding: NameFolding,
) {
    let kind = collision_kind(folding);
    let backend = backend_description(folding);
    let mut surviving_observed = FoldedRefIndex::default();
    for (order, name) in report
        .observed
        .refs
        .keys()
        .filter(|name| !deletions.contains(*name))
        .enumerate()
    {
        surviving_observed.insert(order, name.clone(), fold_ref_key(folding, name));
    }
    let is_surviving_observed =
        |name: &[u8]| report.observed.refs.contains_key(name) && !deletions.contains(name);

    let mut groups: BTreeMap<Vec<u8>, Vec<Vec<u8>>> = BTreeMap::new();
    for (name, target) in branches.iter() {
        if target.is_some() {
            groups
                .entry(fold_ref_key(folding, name))
                .or_default()
                .push(name.clone());
        }
    }
    let mut skipped: Vec<(Vec<u8>, String)> = Vec::new();
    let mut survivors: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for (folded, names) in groups {
        let winner = names
            .iter()
            .find(|name| is_surviving_observed(name))
            .or_else(|| names.first())
            .cloned();
        let Some(winner) = winner else {
            continue;
        };
        for name in &names {
            if *name != winner {
                skipped.push((
                    name.clone(),
                    format!(
                        "skipped {}: {kind} with {} on {backend}",
                        escape(name),
                        escape(&winner)
                    ),
                ));
            }
        }
        if !is_surviving_observed(&winner)
            && let Some(existing) =
                surviving_observed.find_earliest_collision(&winner, &folded, true)
        {
            skipped.push((
                winner.clone(),
                format!(
                    "skipped {}: {kind} with existing ref {} on {backend}",
                    escape(&winner),
                    escape(existing)
                ),
            ));
            continue;
        }
        survivors.push((winner, folded));
    }

    // Prefer surviving observed refs over newly created refs when resolving
    // folded directory/file prefix collisions, breaking ties deterministically
    // by ref name.
    survivors.sort_by(|(left, _), (right, _)| {
        (!is_surviving_observed(left), left).cmp(&(!is_surviving_observed(right), right))
    });
    let mut accepted = FoldedRefIndex::default();
    for (order, (name, folded)) in survivors.into_iter().enumerate() {
        if let Some(winner) = accepted.find_earliest_collision(&name, &folded, false) {
            skipped.push((
                name.clone(),
                format!(
                    "skipped {}: {kind} with {} on {backend}",
                    escape(&name),
                    escape(winner)
                ),
            ));
        } else {
            accepted.insert(order, name, folded);
        }
    }

    for (name, warning) in skipped {
        if let Some(slot) = branches.get_mut(&name) {
            *slot = None;
        }
        report.warnings.push(warning);
    }
}
