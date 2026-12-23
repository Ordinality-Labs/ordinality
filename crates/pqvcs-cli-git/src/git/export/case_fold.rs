use super::{escape, fold_key, BTreeMap, ExportReport, GitId};

pub(super) fn filter_case_colliding_refs(
    branches: &mut BTreeMap<Vec<u8>, Option<GitId>>,
    report: &mut ExportReport,
) {
    let mut observed_by_fold: BTreeMap<Vec<u8>, Vec<Vec<u8>>> = BTreeMap::new();
    for name in report.observed.refs.keys() {
        observed_by_fold
            .entry(fold_key(name))
            .or_default()
            .push(name.clone());
    }
    let mut groups: BTreeMap<Vec<u8>, Vec<Vec<u8>>> = BTreeMap::new();
    for (name, target) in branches.iter() {
        if target.is_some() {
            groups.entry(fold_key(name)).or_default().push(name.clone());
        }
    }
    let mut skipped: Vec<(Vec<u8>, String)> = Vec::new();
    for (folded, names) in groups {
        let winner = names
            .iter()
            .find(|name| report.observed.refs.contains_key(*name))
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
                        "skipped {}: case collision with {} on case-insensitive Git files ref backend",
                        escape(name),
                        escape(&winner)
                    ),
                ));
            }
        }
        if !report.observed.refs.contains_key(&winner) {
            if let Some(existing) = observed_by_fold
                .get(&folded)
                .and_then(|list| list.iter().find(|obs| *obs != &winner))
            {
                skipped.push((
                    winner.clone(),
                    format!(
                        "skipped {}: case collision with existing ref {} on case-insensitive Git files ref backend",
                        escape(&winner),
                        escape(existing)
                    ),
                ));
            }
        }
    }
    for (name, warning) in skipped {
        if let Some(slot) = branches.get_mut(&name) {
            *slot = None;
        }
        report.warnings.push(warning);
    }
}
