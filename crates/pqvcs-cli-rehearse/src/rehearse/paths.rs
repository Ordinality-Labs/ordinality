//! Path-level facts about trees: which files a candidate changed, and what
//! kind of conflict a merge left at a path. Pure reads of a store.

use std::collections::BTreeSet;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Conflict, ConflictSide, EntryKind, Tree, TreeEntry};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::CliError;
use crate::wc::tree::join;

fn load_tree(store: &dyn ObjectStore, id: &ObjectId) -> Result<Tree, CliError> {
    Ok(Tree::decode(&store.get(id)?).map_err(KernelError::from)?)
}

/// Every file path that differs between `base` and `other`, sorted. A
/// directory that exists on one side only contributes every file below it,
/// as `git diff --name-only` lists them.
pub(crate) fn changed_paths(
    store: &dyn ObjectStore,
    base: &ObjectId,
    other: &ObjectId,
) -> Result<BTreeSet<Vec<u8>>, CliError> {
    let mut out = BTreeSet::new();
    if base != other {
        diff_dir(store, Some(base), Some(other), b"", &mut out)?;
    }
    Ok(out)
}

fn leaf(entry: Option<&TreeEntry>) -> Option<&TreeEntry> {
    entry.filter(|entry| entry.kind != EntryKind::Directory)
}

fn diff_dir(
    store: &dyn ObjectStore,
    base: Option<&ObjectId>,
    other: Option<&ObjectId>,
    prefix: &[u8],
    out: &mut BTreeSet<Vec<u8>>,
) -> Result<(), CliError> {
    let base_tree = base.map(|id| load_tree(store, id)).transpose()?;
    let other_tree = other.map(|id| load_tree(store, id)).transpose()?;
    let mut names: BTreeSet<&[u8]> = BTreeSet::new();
    for tree in base_tree.iter().chain(other_tree.iter()) {
        names.extend(tree.entries().iter().map(|entry| entry.name.as_slice()));
    }
    for name in names {
        let before = base_tree.as_ref().and_then(|tree| tree.get(name));
        let after = other_tree.as_ref().and_then(|tree| tree.get(name));
        if before == after {
            continue;
        }
        let path = join(prefix, name);
        let dir = |entry: Option<&TreeEntry>| {
            entry
                .filter(|entry| entry.kind == EntryKind::Directory)
                .map(|entry| entry.target.clone())
        };
        let (before_dir, after_dir) = (dir(before), dir(after));
        if before_dir.is_some() || after_dir.is_some() {
            diff_dir(store, before_dir.as_ref(), after_dir.as_ref(), &path, out)?;
        }
        if leaf(before) != leaf(after) {
            out.insert(path);
        }
    }
    Ok(())
}

/// The name of the conflict a merge recorded at `path` in `tree`, derived
/// from the three sides it kept: `add-add`, `modify-delete`, `delete-delete`,
/// `kind-mismatch` (file against executable, symlink, directory or
/// submodule), `symlink`, `submodule`, `content` (text or binary bytes), or
/// `other` when the path holds no conflict entry.
pub(crate) fn conflict_kind(
    store: &dyn ObjectStore,
    tree: &ObjectId,
    path: &[u8],
) -> Result<&'static str, CliError> {
    let mut current = tree.clone();
    let mut parts = path.split(|&b| b == b'/').peekable();
    while let Some(part) = parts.next() {
        let tree = load_tree(store, &current)?;
        let Some(entry) = tree.get(part) else {
            return Ok("other");
        };
        match (entry.kind, parts.peek().is_some()) {
            (EntryKind::Directory, true) => current = entry.target.clone(),
            (EntryKind::Conflict, false) => {
                let conflict =
                    Conflict::decode(&store.get(&entry.target)?).map_err(KernelError::from)?;
                return Ok(classify(&conflict));
            }
            _ => return Ok("other"),
        }
    }
    Ok("other")
}

fn classify(conflict: &Conflict) -> &'static str {
    let kind = |side: &ConflictSide| side.kind;
    match (
        kind(&conflict.base),
        kind(&conflict.current),
        kind(&conflict.other),
    ) {
        (None, Some(_), Some(_)) => "add-add",
        (Some(_), None, None) => "delete-delete",
        (Some(_), None, Some(_)) | (Some(_), Some(_), None) => "modify-delete",
        (_, Some(current), Some(other)) if current != other => "kind-mismatch",
        (_, Some(EntryKind::Symlink), _) => "symlink",
        (_, Some(EntryKind::Submodule), _) => "submodule",
        _ => "content",
    }
}
