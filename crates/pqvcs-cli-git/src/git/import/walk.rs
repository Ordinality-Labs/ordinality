//! Commit graph walking and foreign-path warning helpers for Git import.

use std::collections::{HashMap, HashSet};

use pqvcs_kernel::git::{parse_commit_body, GitId, GitObjectType};
use pqvcs_kernel::KernelError;

use super::{effective_parents, import_limit, read_commit};
use crate::git::mapping::Mapping;
use crate::git::objects::CatFile;
use pqvcs_cli_core::display::escape;
use pqvcs_cli_core::wc::portable::fold;
use pqvcs_cli_core::CliError;

enum Visit {
    Enter(GitId),
    Finish(GitId),
}

pub(super) struct Walk {
    pub(super) order: Vec<GitId>,
    pub(super) bodies: HashMap<GitId, Vec<u8>>,
}

/// Walks parents-first from `roots`. Every root is required: it is visited
/// even when reached first as another root's ancestor, and it never counts
/// against the limit, which only bounds the optional unmapped ancestors.
pub(super) fn walk_commits(
    reader: &mut CatFile,
    mapping: &Mapping,
    sync_reachable: &HashSet<GitId>,
    shallow: &HashSet<GitId>,
    roots: &[GitId],
    tips_only: bool,
) -> Result<Walk, CliError> {
    let required: HashSet<&GitId> = roots.iter().collect();
    let optional_limit = import_limit().saturating_sub(required.len());
    let mut optional = 0_usize;
    let mut order = Vec::new();
    let mut bodies = HashMap::new();
    let mut active = HashSet::new();
    let mut done = HashSet::new();
    let mut boundary = HashSet::new();
    let mut work: Vec<Visit> = roots
        .iter()
        .rev()
        .map(|id| Visit::Enter(id.clone()))
        .collect();
    while let Some(visit) = work.pop() {
        match visit {
            Visit::Enter(id) => {
                let root = required.contains(&id);
                if mapping.revision_for_git(&id).is_some()
                    || (!root && sync_reachable.contains(&id))
                    || done.contains(&id)
                    || active.contains(&id)
                    || boundary.contains(&id)
                {
                    continue;
                }
                if !root {
                    if tips_only || optional >= optional_limit {
                        boundary.insert(id);
                        continue;
                    }
                    optional = optional.saturating_add(1);
                }
                let body = read_commit(reader, &id)?;
                let parsed = parse_commit_body(id.format(), &body).map_err(KernelError::from)?;
                let parents = effective_parents(&id, &parsed.parents, shallow).to_vec();
                active.insert(id.clone());
                bodies.insert(id.clone(), body);
                work.push(Visit::Finish(id));
                for parent in parents.iter().rev() {
                    work.push(Visit::Enter(parent.clone()));
                }
            }
            Visit::Finish(id) => {
                active.remove(&id);
                if done.insert(id.clone()) {
                    order.push(id);
                }
            }
        }
    }
    Ok(Walk { order, bodies })
}

#[doc(hidden)]
pub fn object(
    reader: &mut CatFile,
    id: &GitId,
    expected: GitObjectType,
) -> Result<Vec<u8>, CliError> {
    match reader.read(id)? {
        Some((kind, body)) if kind == expected => Ok(body),
        Some(_) => Err(CliError::GitData(
            "unexpected Git object type during import",
        )),
        None => Err(CliError::GitData("Git object is missing during import")),
    }
}

fn ord_alias(name: &[u8]) -> bool {
    let end = name
        .iter()
        .rposition(|&b| b != b' ' && b != b'.')
        .map_or(0, |p| p.saturating_add(1));
    let trimmed = name.get(..end).unwrap_or_default();
    let folded = match std::str::from_utf8(trimmed) {
        Ok(s) => fold(s).into_bytes(),
        Err(_) => trimmed.to_ascii_uppercase(),
    };
    folded == b".ORD"
        || folded
            .strip_prefix(b"ORD~")
            .is_some_and(|digits| !digits.is_empty() && digits.iter().all(u8::is_ascii_digit))
}

fn ord_alias_in_path(path: &[u8]) -> bool {
    path.split(|&b| b == b'/').any(ord_alias)
}

#[doc(hidden)]
pub fn foreign_warning(path: &[u8], commit: &GitId) -> Option<String> {
    ord_alias_in_path(path).then(|| {
        format!(
            "imported commit {} leaves Git path {} inside .ord as a foreign entry",
            hex::encode(commit.bytes()),
            escape(path)
        )
    })
}
