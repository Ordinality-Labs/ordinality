use std::collections::{BTreeMap, BTreeSet, HashMap};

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
    pub(crate) fn check_depth(&self, depth: usize) -> Result<(), CliError> {
        if depth >= MAX_DEPTH {
            return Err(KernelError::from(DecodeError::InvalidValue {
                field: "working-copy tree depth limit",
            })
            .into());
        }
        Ok(())
    }

    pub(crate) fn enter(&mut self, tree: &Tree, prefix: &[u8]) -> Result<(), CliError> {
        let depth = if prefix.is_empty() {
            0
        } else {
            prefix.split(|&b| b == b'/').count()
        };
        self.enter_raw(
            depth,
            prefix.len(),
            tree.entries().iter().map(|entry| entry.name.len()),
        )
    }

    pub(crate) fn enter_raw<I>(
        &mut self,
        depth: usize,
        prefix_len: usize,
        name_lens: I,
    ) -> Result<(), CliError>
    where
        I: IntoIterator<Item = usize>,
    {
        self.check_depth(depth)?;
        let exceeded = |field| KernelError::from(DecodeError::InvalidValue { field });
        let sep_prefix_len = prefix_len.saturating_add(usize::from(prefix_len > 0));
        for name_len in name_lens {
            self.entries = self
                .entries
                .checked_sub(1)
                .ok_or_else(|| exceeded("working-copy tree entry limit"))?;
            self.path_bytes = self
                .path_bytes
                .checked_sub(sep_prefix_len.saturating_add(name_len))
                .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
        }
        Ok(())
    }
}

/// Aggregated expanded-tree counts for one tree node, used for O(unique nodes)
/// DAG budget validation before performing per-path I/O.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct TreeStats {
    entries: usize,
    path_bytes: usize,
    max_depth: usize,
}

impl TreeStats {
    pub(crate) fn add_entry(
        &mut self,
        name_len: usize,
        child: Option<Self>,
    ) -> Result<(), CliError> {
        let exceeded = |field| KernelError::from(DecodeError::InvalidValue { field });
        if let Some(child) = child {
            let child_depth = child
                .max_depth
                .checked_add(1)
                .filter(|&d| d < MAX_DEPTH)
                .ok_or_else(|| exceeded("working-copy tree depth limit"))?;
            if child_depth > self.max_depth {
                self.max_depth = child_depth;
            }
        }
        self.entries = self
            .entries
            .checked_add(1)
            .filter(|&n| n <= MAX_ENTRIES)
            .ok_or_else(|| exceeded("working-copy tree entry limit"))?;
        self.path_bytes = self
            .path_bytes
            .checked_add(name_len)
            .filter(|&n| n <= MAX_PATH_BYTES)
            .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
        if let Some(child) = child {
            self.entries = self
                .entries
                .checked_add(child.entries)
                .filter(|&n| n <= MAX_ENTRIES)
                .ok_or_else(|| exceeded("working-copy tree entry limit"))?;
            self.path_bytes = child
                .entries
                .checked_mul(name_len.saturating_add(1))
                .and_then(|extra| extra.checked_add(child.path_bytes))
                .and_then(|total| self.path_bytes.checked_add(total))
                .filter(|&n| n <= MAX_PATH_BYTES)
                .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
        }
        Ok(())
    }

    pub(crate) fn check_at(self, depth: usize, prefix_len: usize) -> Result<(), CliError> {
        let exceeded = |field| KernelError::from(DecodeError::InvalidValue { field });
        if depth.saturating_add(self.max_depth) >= MAX_DEPTH {
            return Err(exceeded("working-copy tree depth limit").into());
        }
        if self.entries > MAX_ENTRIES {
            return Err(exceeded("working-copy tree entry limit").into());
        }
        let sep_prefix_len = prefix_len.saturating_add(usize::from(prefix_len > 0));
        self.entries
            .checked_mul(sep_prefix_len)
            .and_then(|extra| extra.checked_add(self.path_bytes))
            .filter(|&n| n <= MAX_PATH_BYTES)
            .ok_or_else(|| exceeded("working-copy tree path byte limit"))?;
        Ok(())
    }
}

/// Validates that the expanded Ordinality tree rooted at `root_id` fits within
/// [`TreeBudget`] in O(unique trees) using post-order DAG memoization.
pub(crate) fn validate_ord_tree_budget(
    store: &dyn ObjectStore,
    root_id: &ObjectId,
    prefix: &[u8],
) -> Result<(), CliError> {
    struct Frame {
        id: ObjectId,
        parent_name_len: Option<usize>,
        depth: usize,
        stats: TreeStats,
        pending_dirs: Vec<(usize, ObjectId)>,
    }

    let initial_depth = if prefix.is_empty() {
        0
    } else {
        prefix.split(|&b| b == b'/').count()
    };
    let budget = TreeBudget::default();
    let enter =
        |id: ObjectId, parent_name_len: Option<usize>, depth: usize| -> Result<Frame, CliError> {
            budget.check_depth(depth)?;
            let tree = Tree::decode(&store.get(&id)?).map_err(KernelError::from)?;
            let mut stats = TreeStats::default();
            let mut pending_dirs = Vec::new();
            for entry in tree.entries() {
                if entry.kind == EntryKind::Directory {
                    pending_dirs.push((entry.name.len(), entry.target.clone()));
                } else {
                    stats.add_entry(entry.name.len(), None)?;
                }
            }
            pending_dirs.reverse();
            Ok(Frame {
                id,
                parent_name_len,
                depth,
                stats,
                pending_dirs,
            })
        };

    let mut memo: HashMap<ObjectId, TreeStats> = HashMap::new();
    let mut stack = vec![enter(root_id.clone(), None, initial_depth)?];
    loop {
        let mut next_child = None;
        {
            let Some(frame) = stack.last_mut() else {
                return Ok(());
            };
            while let Some((name_len, child_id)) = frame.pending_dirs.pop() {
                let child_depth = frame.depth.saturating_add(1);
                budget.check_depth(child_depth)?;
                if let Some(&child_stats) = memo.get(&child_id) {
                    frame.stats.add_entry(name_len, Some(child_stats))?;
                    continue;
                }
                next_child = Some((name_len, child_id, child_depth));
                break;
            }
        }
        if let Some((name_len, child_id, child_depth)) = next_child {
            stack.push(enter(child_id, Some(name_len), child_depth)?);
            continue;
        }
        let Some(frame) = stack.pop() else {
            return Ok(());
        };
        memo.insert(frame.id, frame.stats);
        if let Some(parent) = stack.last_mut() {
            if let Some(name_len) = frame.parent_name_len {
                parent.stats.add_entry(name_len, Some(frame.stats))?;
            }
        } else {
            frame.stats.check_at(initial_depth, prefix.len())?;
            return Ok(());
        }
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
    fn tree_budget_enter_raw_enforces_depth_entries_and_path_bytes() {
        let mut budget = TreeBudget::default();
        assert!(matches!(
            budget.enter_raw(MAX_DEPTH, 0, []),
            Err(CliError::Kernel(KernelError::Decode(
                DecodeError::InvalidValue {
                    field: "working-copy tree depth limit",
                }
            )))
        ));

        let mut budget = TreeBudget {
            entries: 2,
            ..TreeBudget::default()
        };
        assert!(matches!(
            budget.enter_raw(0, 0, [1, 1, 1]),
            Err(CliError::Kernel(KernelError::Decode(
                DecodeError::InvalidValue {
                    field: "working-copy tree entry limit",
                }
            )))
        ));

        let mut budget = TreeBudget {
            path_bytes: 5,
            ..TreeBudget::default()
        };
        // prefix_len=2 ("ab") -> sep_prefix_len=3 ("ab/") + name_len=3 = 6 > 5
        assert!(matches!(
            budget.enter_raw(1, 2, [3]),
            Err(CliError::Kernel(KernelError::Decode(
                DecodeError::InvalidValue {
                    field: "working-copy tree path byte limit",
                }
            )))
        ));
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
