use std::collections::{BTreeMap, BTreeSet};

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

pub(super) fn filter_case_colliding_refs(
    branches: &mut BTreeMap<Vec<u8>, Option<GitId>>,
    deletions: &BTreeSet<Vec<u8>>,
    report: &mut ExportReport,
    folding: NameFolding,
) {
    let kind = collision_kind(folding);
    let backend = backend_description(folding);
    let surviving_observed: Vec<(Vec<u8>, Vec<u8>)> = report
        .observed
        .refs
        .keys()
        .filter(|name| !deletions.contains(*name))
        .map(|name| (name.clone(), fold_ref_key(folding, name)))
        .collect();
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
            && let Some((existing, _)) = surviving_observed.iter().find(|(obs, obs_folded)| {
                *obs != winner
                    && (*obs_folded == folded
                        || case_only_df_collides(&winner, &folded, obs, obs_folded))
            })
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
    let mut accepted: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for (name, folded) in survivors {
        if let Some((winner, _)) = accepted.iter().find(|(acc_name, acc_folded)| {
            case_only_df_collides(&name, &folded, acc_name, acc_folded)
        }) {
            skipped.push((
                name.clone(),
                format!(
                    "skipped {}: {kind} with {} on {backend}",
                    escape(&name),
                    escape(winner)
                ),
            ));
        } else {
            accepted.push((name, folded));
        }
    }

    for (name, warning) in skipped {
        if let Some(slot) = branches.get_mut(&name) {
            *slot = None;
        }
        report.warnings.push(warning);
    }
}
