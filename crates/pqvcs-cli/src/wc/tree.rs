use std::collections::{BTreeMap, BTreeSet};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::{DecodeError, KernelError};

use crate::error::CliError;
use crate::wc::state::Entry;

const MAX_ENTRIES: usize = 1_000_000;
const MAX_PATH_BYTES: usize = 128 << 20;
const MAX_DEPTH: usize = 256;

#[derive(Debug)]
pub(crate) struct TreeBudget {
    entries: usize,
    path_bytes: usize,
}

impl Default for TreeBudget {
    fn default() -> Self {
        Self {
            entries: MAX_ENTRIES,
            path_bytes: MAX_PATH_BYTES,
        }
    }
}

impl TreeBudget {
    pub(crate) fn enter(&mut self, tree: &Tree, prefix: &[u8]) -> Result<(), CliError> {
        let exceeded = |field| KernelError::from(DecodeError::InvalidValue { field });
        if !prefix.is_empty() && prefix.split(|&b| b == b'/').count() >= MAX_DEPTH {
            return Err(exceeded("working-copy tree depth limit").into());
        }
        self.entries = self
            .entries
            .checked_sub(tree.entries().len())
            .ok_or_else(|| exceeded("working-copy tree entry limit"))?;
        let prefix_len = prefix.len().saturating_add(usize::from(!prefix.is_empty()));
        for entry in tree.entries() {
            self.path_bytes = self
                .path_bytes
                .checked_sub(prefix_len.saturating_add(entry.name.len()))
                .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(crate) enum EmptyDirs {
    Omit,
    Keep,
}

/// The Tree's entries by path, directories expanded. Submodules and directory
/// entries that do not target a Tree stay single entries and can be marked opaque.
pub(crate) fn flatten(
    store: &dyn ObjectStore,
    tree: &Tree,
    out: &mut BTreeMap<Vec<u8>, Entry>,
    opaque: Option<&mut Vec<Vec<u8>>>,
    empty_dirs: EmptyDirs,
) -> Result<(), CliError> {
    flatten_at(
        store,
        tree,
        b"",
        Some(out),
        opaque,
        None,
        empty_dirs,
        &mut TreeBudget::default(),
    )
}

/// [`flatten`], also recording the paths of empty-directory markers emitted
/// when `empty_dirs` is [`EmptyDirs::Keep`]. Directory entries whose target
/// does not decode as a [`Tree`] are not recorded in `empty_dir_paths`, so
/// callers can filter out only the entries that [`EmptyDirs::Omit`] omits.
pub(crate) fn flatten_with_empty_dirs(
    store: &dyn ObjectStore,
    tree: &Tree,
    out: &mut BTreeMap<Vec<u8>, Entry>,
    opaque: Option<&mut Vec<Vec<u8>>>,
    empty_dir_paths: &mut BTreeSet<Vec<u8>>,
    empty_dirs: EmptyDirs,
) -> Result<(), CliError> {
    flatten_at(
        store,
        tree,
        b"",
        Some(out),
        opaque,
        Some(empty_dir_paths),
        empty_dirs,
        &mut TreeBudget::default(),
    )
}

/// Flattens a subtree rooted at `prefix` with [`EmptyDirs::Omit`].
pub(crate) fn flatten_subtree_omit(
    store: &dyn ObjectStore,
    tree: &Tree,
    prefix: &[u8],
    out: &mut BTreeMap<Vec<u8>, Entry>,
) -> Result<(), CliError> {
    flatten_at(
        store,
        tree,
        prefix,
        Some(out),
        None,
        None,
        EmptyDirs::Omit,
        &mut TreeBudget::default(),
    )
}

pub(super) fn validate(store: &dyn ObjectStore, root: &Tree) -> Result<(), CliError> {
    flatten_at(
        store,
        root,
        b"",
        None,
        None,
        None,
        EmptyDirs::Omit,
        &mut TreeBudget::default(),
    )
}

#[allow(clippy::too_many_arguments)]
fn flatten_at(
    store: &dyn ObjectStore,
    tree: &Tree,
    prefix: &[u8],
    mut out: Option<&mut BTreeMap<Vec<u8>, Entry>>,
    mut opaque: Option<&mut Vec<Vec<u8>>>,
    mut empty_dir_paths: Option<&mut BTreeSet<Vec<u8>>>,
    empty_dirs: EmptyDirs,
    budget: &mut TreeBudget,
) -> Result<(), CliError> {
    budget.enter(tree, prefix)?;
    for entry in tree.entries() {
        let path = join(prefix, &entry.name);
        let mut is_empty_dir_marker = false;
        if entry.kind == EntryKind::Directory {
            if let Ok(sub) = Tree::decode(&store.get(&entry.target)?) {
                if !matches!(empty_dirs, EmptyDirs::Keep) || !sub.entries().is_empty() {
                    flatten_at(
                        store,
                        &sub,
                        &path,
                        out.as_deref_mut(),
                        opaque.as_deref_mut(),
                        empty_dir_paths.as_deref_mut(),
                        empty_dirs,
                        budget,
                    )?;
                    continue;
                }
                is_empty_dir_marker = true;
            }
        }
        if is_empty_dir_marker {
            if let Some(empty_dir_paths) = empty_dir_paths.as_deref_mut() {
                empty_dir_paths.insert(path.clone());
            }
        }
        if matches!(entry.kind, EntryKind::Directory | EntryKind::Submodule) {
            if let Some(opaque) = opaque.as_deref_mut() {
                opaque.push(path.clone());
            }
        }
        if let Some(out) = out.as_deref_mut() {
            out.insert(
                path,
                Entry {
                    kind: entry.kind,
                    target: entry.target.clone(),
                },
            );
        }
    }
    Ok(())
}

/// Stores the [`Tree`] objects for `entries` (sorted, `/`-separated paths,
/// with no path below another's entry) bottom-up in `store` and returns the
/// root tree's [`ObjectId`].
pub fn build_tree(
    store: &dyn ObjectStore,
    entries: &BTreeMap<Vec<u8>, Entry>,
) -> Result<ObjectId, CliError> {
    let list: Vec<(&[u8], &Entry)> = entries.iter().map(|(p, e)| (p.as_slice(), e)).collect();
    build_level(store, &list)
}

fn build_level(store: &dyn ObjectStore, entries: &[(&[u8], &Entry)]) -> Result<ObjectId, CliError> {
    let mut out = Vec::new();
    let mut rest = entries;
    while let Some((&(path, entry), tail)) = rest.split_first() {
        let Some(cut) = path.iter().position(|&b| b == b'/') else {
            out.push(TreeEntry {
                name: path.to_vec(),
                kind: entry.kind,
                target: entry.target.clone(),
            });
            rest = tail;
            continue;
        };
        let name = path.get(..cut).unwrap_or_default();
        // Paths below `name/` are contiguous in sorted order.
        let n = rest
            .iter()
            .take_while(|(p, _)| p.get(..cut) == Some(name) && p.get(cut) == Some(&b'/'))
            .count();
        let (group, tail) = rest.split_at_checked(n).unwrap_or((rest, &[]));
        let sub: Vec<(&[u8], &Entry)> = group
            .iter()
            .map(|&(p, e)| (p.get(cut.saturating_add(1)..).unwrap_or_default(), e))
            .collect();
        out.push(TreeEntry {
            name: name.to_vec(),
            kind: EntryKind::Directory,
            target: build_level(store, &sub)?,
        });
        rest = tail;
    }
    let tree = Tree::new(out)?;
    Ok(store.put(&tree.encode()?)?)
}

/// `prefix/name`, or `name` at the root.
pub(crate) fn join(prefix: &[u8], name: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(prefix.len().saturating_add(name.len()).saturating_add(1));
    if !prefix.is_empty() {
        p.extend_from_slice(prefix);
        p.push(b'/');
    }
    p.extend_from_slice(name);
    p
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::history::TreeEntry;
    use pqvcs_kernel::store::MemoryStore;

    #[test]
    fn flatten_counts_reused_subtree_at_each_path() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let leaf = Tree::new(vec![TreeEntry {
            name: b"leaf".to_vec(),
            kind: EntryKind::File,
            target: pqvcs_kernel::hash::ObjectId::of_encoded(HashAlgorithm::Sha384, b"leaf"),
        }])
        .unwrap();
        let child = store.put(&leaf.encode().unwrap()).unwrap();
        let root = Tree::new(
            [b"a", b"b", b"c"]
                .into_iter()
                .map(|name| TreeEntry {
                    name: name.to_vec(),
                    kind: EntryKind::Directory,
                    target: child.clone(),
                })
                .collect(),
        )
        .unwrap();
        let mut budget = TreeBudget {
            entries: 5,
            ..TreeBudget::default()
        };
        let mut flat = BTreeMap::new();
        assert!(matches!(
            flatten_at(
                &store,
                &root,
                b"",
                Some(&mut flat),
                None,
                None,
                EmptyDirs::Omit,
                &mut budget
            ),
            Err(CliError::Kernel(KernelError::Decode(
                DecodeError::InvalidValue {
                    field: "working-copy tree entry limit",
                }
            )))
        ));
        assert_eq!(flat.len(), 2);
    }

    #[test]
    fn tree_budget_rejects_excessive_depth_and_path_bytes() {
        let tree = Tree::new(Vec::new()).unwrap();
        let mut budget = TreeBudget::default();
        assert!(budget.enter(&tree, &b"a/".repeat(MAX_DEPTH)).is_err());
        let tree = Tree::new(vec![TreeEntry {
            name: b"leaf".to_vec(),
            kind: EntryKind::File,
            target: pqvcs_kernel::hash::ObjectId::of_encoded(HashAlgorithm::Sha384, b"leaf"),
        }])
        .unwrap();
        budget.path_bytes = 5;
        assert!(budget.enter(&tree, b"ab").is_err());
    }

    #[test]
    fn build_tree_round_trips_through_flatten() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let mut expected = BTreeMap::new();
        expected.insert(
            b"a.txt".to_vec(),
            Entry {
                kind: EntryKind::File,
                target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"a"),
            },
        );
        expected.insert(
            b"dir/nested/b.txt".to_vec(),
            Entry {
                kind: EntryKind::Executable,
                target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"b"),
            },
        );
        expected.insert(
            b"dir/c.txt".to_vec(),
            Entry {
                kind: EntryKind::Symlink,
                target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"c"),
            },
        );

        let root_id = build_tree(&store, &expected).unwrap();
        let root = Tree::decode(&store.get(&root_id).unwrap()).unwrap();
        let mut actual = BTreeMap::new();
        flatten(&store, &root, &mut actual, None, EmptyDirs::Omit).unwrap();
        assert_eq!(actual, expected);

        let empty_id = build_tree(&store, &BTreeMap::new()).unwrap();
        let empty = Tree::decode(&store.get(&empty_id).unwrap()).unwrap();
        assert!(empty.entries().is_empty());
    }
}
