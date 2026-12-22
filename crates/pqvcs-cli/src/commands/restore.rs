//! `ord restore [--from R] [--force] [P...]` (Requirement 11.5).

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::rc::Rc;

use clap::Args;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_keystore::KeyStore;

use crate::commands::dry_run::{render_dry_run_preview, run_dry_run};
use crate::display::escape;
use crate::error::CliError;
use crate::helpers::load_view;
use crate::keys::current_signer;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::revset;
use crate::wc::checkout::{self, CheckoutReport};
use crate::wc::portable::fold_key;
use crate::wc::tree::{join, EmptyDirs, TreeBudget, TreeCache, TreePatch};

use super::integrate::load_change;
use super::save::{id_prefix, paths_for_repo, print_snapshot_warnings, write_stdout};
use super::RunContext;

/// Arguments of `ord restore`.
#[derive(Debug, Args)]
pub struct RestoreArgs {
    /// The revision to take files from (default `@-`, the parent).
    #[arg(long)]
    pub from: Option<String>,
    /// Allow restore during a Git operation (reserved for the Git bridge).
    #[arg(long)]
    pub force: bool,
    /// Show what restore would change without modifying the repository or working copy.
    #[arg(short = 'n', long)]
    pub dry_run: bool,
    /// The paths to restore (default: every path).
    pub paths: Vec<PathBuf>,
}

struct RestorePlan {
    current: Change,
    target_tree: ObjectId,
    resolved_paths: Vec<Vec<u8>>,
}

/// Takes paths from another revision and checks them out.
pub fn restore(args: &RestoreArgs, ctx: &RunContext) -> Result<(), CliError> {
    if args.dry_run {
        return restore_dry_run(args, ctx);
    }
    let repo = Repo::open(ctx.repo_dir(), LockMode::Write)?;
    super::undo::refuse_git_in_progress(&repo, args.force)?;
    let (mut idx, _) = OpIndex::open(&repo)?;
    let key_store = KeyStore::device_default()?;
    let signer = current_signer(&repo, &key_store, SystemClock.now())?;
    let paths = paths_for_repo(&repo, ctx.work_dir(), &args.paths)?;
    let report = super::prepare(&repo, &mut idx, &signer, &key_store, &[])?;
    print_snapshot_warnings(&report);

    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(KernelError::InvalidParams(
            "restore needs the init operation first",
        ))?;
    let view = load_view(repo.store(), &view_id)?;
    let from_expr = args.from.as_deref().unwrap_or("@-");
    let plan = plan_restore(
        repo.store(),
        repo.config().hash,
        repo.config().case_insensitive,
        &idx,
        &view,
        from_expr,
        &paths,
    )?;

    let restored_change = Change {
        id: plan.current.id,
        parents: plan.current.parents.clone(),
        predecessors: vec![view.working_copy.clone()],
        tree: plan.target_tree.clone(),
        description: plan.current.description.clone(),
        time: SystemClock.now(),
    };
    let restored = repo.store().put(&restored_change.encode()?)?;
    let next_view = View::new_with_tags(
        restored.clone(),
        view.branches().to_vec(),
        view.tags().to_vec(),
    )?;

    checkout::begin(&repo, &plan.current.tree, &plan.target_tree)?;
    let op = record(
        &repo,
        &mut idx,
        &signer,
        op_type::RESTORE,
        &next_view,
        std::slice::from_ref(&restored),
        None,
    )?;
    let report = match checkout::checkout(
        &repo,
        &mut idx,
        &signer,
        &plan.current.tree,
        &plan.target_tree,
    ) {
        Ok(report) => report,
        Err(source) => {
            return Err(CliError::RecordedThenFailed {
                op: id_prefix(&op),
                source: Box::new(source),
            })
        }
    };
    let text = render_restore(&plan.resolved_paths, &report);
    write_stdout(&text)
        .and_then(|()| super::finish(&repo, &mut idx, &signer))
        .map_err(|source| CliError::RecordedThenFailed {
            op: id_prefix(&op),
            source: Box::new(source),
        })
}

/// Read-only preview of `ord restore --dry-run`. Opens under the shared lock
/// and never mutates `.ord/oplog`, `.ord/objects`, `.ord/wc-state`, or the
/// working copy.
fn restore_dry_run(args: &RestoreArgs, ctx: &RunContext) -> Result<(), CliError> {
    run_dry_run(ctx, args.force, "ord restore", |state| {
        let paths = paths_for_repo(state.repo, ctx.work_dir(), &args.paths)?;
        let view = state.effective_view()?;
        let from_expr = args.from.as_deref().unwrap_or("@-");
        let plan = plan_restore(
            state.overlay,
            state.repo.config().hash,
            state.repo.config().case_insensitive,
            state.idx,
            &view,
            from_expr,
            &paths,
        )?;
        let header = if plan.resolved_paths.is_empty() {
            format!(
                "would restore all paths from {}",
                escape(from_expr.as_bytes())
            )
        } else {
            format!(
                "would restore {} {} from {}",
                plan.resolved_paths.len(),
                if plan.resolved_paths.len() == 1 {
                    "path"
                } else {
                    "paths"
                },
                escape(from_expr.as_bytes()),
            )
        };
        let out = render_dry_run_preview(
            state.overlay,
            &header,
            &plan.current.tree,
            &plan.target_tree,
        )?;
        write_stdout(&out)
    })
}

fn plan_restore(
    store: &dyn ObjectStore,
    hash: HashAlgorithm,
    case_insensitive: bool,
    idx: &OpIndex,
    view: &View,
    from_expr: &str,
    paths: &[Vec<u8>],
) -> Result<RestorePlan, CliError> {
    let source_revision = revset::resolve_with(store, hash, idx, Some(view), from_expr)?;
    let source_change = load_change(store, &source_revision)?;
    let current = load_change(store, &view.working_copy)?;

    let mut resolved_paths = Vec::with_capacity(paths.len());
    let target_tree = if paths.is_empty() {
        source_change.tree.clone()
    } else {
        let mut cache = TreeCache::new(store);
        for path in paths {
            resolved_paths.push(resolve_restore_path(
                &mut cache,
                &current.tree,
                &source_change.tree,
                path,
                case_insensitive,
            )?);
        }
        apply_restore_paths(
            &mut cache,
            &current.tree,
            &source_change.tree,
            &resolved_paths,
        )?
    };
    Ok(RestorePlan {
        current,
        target_tree,
        resolved_paths,
    })
}

/// Resolves a user restore path against `current_root` and `source_root`.
/// Empty paths (representing `.`) are returned unchanged.
/// On case-sensitive repositories, returns `path` if it exists in `source` or
/// `current`, and errors with [`CliError::PathNotFound`] otherwise.
/// On case-insensitive repositories, prefers an exact match in `source` or
/// `current`; otherwise falls back to an unambiguous case-folded match,
/// erroring if no path matches or if multiple distinct spellings match.
fn resolve_restore_path(
    cache: &mut TreeCache<'_>,
    current_root: &ObjectId,
    source_root: &ObjectId,
    path: &[u8],
    case_insensitive: bool,
) -> Result<Vec<u8>, CliError> {
    if path.is_empty() {
        return Ok(Vec::new());
    }
    if cache.has_exact_path(source_root, path, EmptyDirs::Omit)?
        || cache.has_exact_path(current_root, path, EmptyDirs::Omit)?
    {
        return Ok(path.to_vec());
    }
    if !case_insensitive {
        return Err(CliError::PathNotFound(path.to_vec()));
    }
    let wanted = component_matchers(cache, current_root, source_root, path)?;
    let mut matches = BTreeSet::new();
    collect_case_matches(cache, source_root, &wanted, &mut matches)?;
    collect_case_matches(cache, current_root, &wanted, &mut matches)?;
    match matches.len() {
        0 => Err(CliError::PathNotFound(path.to_vec())),
        1 => {
            let resolved = matches.into_iter().next().unwrap_or_else(|| path.to_vec());
            if has_ancestor_case_clash(cache, current_root, source_root, &resolved)? {
                return Err(CliError::Kernel(KernelError::InvalidParams(
                    "ambiguous path differing only in case; pass the exact spelling",
                )));
            }
            Ok(resolved)
        }
        _ => Err(CliError::Kernel(KernelError::InvalidParams(
            "ambiguous path differing only in case; pass the exact spelling",
        ))),
    }
}

fn has_ancestor_case_clash(
    cache: &mut TreeCache<'_>,
    current_root: &ObjectId,
    source_root: &ObjectId,
    resolved: &[u8],
) -> Result<bool, CliError> {
    if !cache.has_exact_path(source_root, resolved, EmptyDirs::Omit)? {
        return Ok(false);
    }
    let mut wanted = Vec::new();
    for ancestor in ancestors(resolved) {
        wanted.clear();
        wanted.extend(
            ancestor
                .split(|&b| b == b'/')
                .map(|c| Component::Folded(fold_key(c))),
        );
        let mut spellings = BTreeSet::new();
        collect_case_matches(cache, current_root, &wanted, &mut spellings)?;
        if spellings.iter().any(|s| s.as_slice() != ancestor) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// One component of a requested path: matched exactly or case-folded.
enum Component {
    Exact(Vec<u8>),
    Folded(Vec<u8>),
}

impl Component {
    fn matches(&self, comp: &[u8]) -> bool {
        match self {
            Self::Exact(exact) => comp == exact.as_slice(),
            Self::Folded(key) => fold_key(comp) == *key,
        }
    }
}

/// Builds the per-component matchers for 'path', resolving ancestors
/// component by component. A component is pinned to its exact spelling when
/// one tree holds both that spelling and another case variant of it at the
/// same level (case-distinct siblings such as 'Docs' and 'docs'), so matching
/// stays on the branch the request named. Otherwise it is case-folded.
fn component_matchers(
    cache: &mut TreeCache<'_>,
    current_root: &ObjectId,
    source_root: &ObjectId,
    path: &[u8],
) -> Result<Vec<Component>, CliError> {
    let mut out: Vec<Component> = Vec::new();
    for comp in path.split(|&b| b == b'/') {
        let key = fold_key(comp);
        let pinned = has_sibling_case_variant(cache, current_root, &out, comp, &key)?
            || has_sibling_case_variant(cache, source_root, &out, comp, &key)?;
        out.push(if pinned {
            Component::Exact(comp.to_vec())
        } else {
            Component::Folded(key)
        });
    }
    Ok(out)
}

/// Whether `root` holds, under one exact parent directory matching `parents`,
/// both the exact spelling `comp` and a different spelling that folds to
/// `key`. Spellings are tracked per exact parent directory, so children of two
/// unrelated directories that both match a folded parent (such as
/// `Docs/sub` and `docs/Sub`) are never treated as siblings.
fn has_sibling_case_variant(
    cache: &mut TreeCache<'_>,
    root: &ObjectId,
    parents: &[Component],
    comp: &[u8],
    key: &[u8],
) -> Result<bool, CliError> {
    let budget = TreeBudget::default();
    let mut dirs: Vec<Rc<Tree>> = vec![cache.load(root)?];
    for (depth, parent) in parents.iter().enumerate() {
        budget.check_depth(depth)?;
        let mut next = Vec::new();
        for dir in dirs {
            for entry in dir.entries() {
                if entry.kind != EntryKind::Directory || !parent.matches(&entry.name) {
                    continue;
                }
                if let Some(sub) = cache.try_load(&entry.target)? {
                    next.push(sub);
                }
            }
        }
        dirs = next;
        if dirs.is_empty() {
            return Ok(false);
        }
    }
    let depth = parents.len();
    budget.check_depth(depth)?;
    for dir in dirs {
        let mut has_exact = false;
        let mut has_other = false;
        for entry in dir.entries() {
            let is_exact = entry.name.as_slice() == comp;
            if !is_exact && fold_key(&entry.name).as_slice() != key {
                continue;
            }
            if !cache.entry_has_content(entry, depth, EmptyDirs::Omit, &budget)? {
                continue;
            }
            if is_exact {
                has_exact = true;
            } else {
                has_other = true;
            }
            if has_exact && has_other {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn collect_case_matches(
    cache: &mut TreeCache<'_>,
    root: &ObjectId,
    wanted: &[Component],
    out: &mut BTreeSet<Vec<u8>>,
) -> Result<(), CliError> {
    if wanted.is_empty() {
        return Ok(());
    }
    let root_tree = cache.load(root)?;
    let budget = TreeBudget::default();
    collect_case_matches_at(cache, &root_tree, b"", 0, wanted, &budget, out)
}

fn collect_case_matches_at(
    cache: &mut TreeCache<'_>,
    tree: &Tree,
    prefix: &[u8],
    depth: usize,
    wanted: &[Component],
    budget: &TreeBudget,
    out: &mut BTreeSet<Vec<u8>>,
) -> Result<(), CliError> {
    budget.check_depth(depth)?;
    let Some((want, rest)) = wanted.split_first() else {
        return Ok(());
    };
    let child_depth = depth.saturating_add(1);
    for entry in tree.entries() {
        if !want.matches(&entry.name) {
            continue;
        }
        let path = join(prefix, &entry.name);
        if rest.is_empty() {
            if cache.entry_has_content(entry, depth, EmptyDirs::Omit, budget)? {
                out.insert(path);
            }
        } else if entry.kind == EntryKind::Directory {
            if let Some(sub) = cache.try_load(&entry.target)? {
                collect_case_matches_at(cache, &sub, &path, child_depth, rest, budget, out)?;
            }
        }
    }
    Ok(())
}

/// Applies `resolved_paths` from `source_root` onto `current_root` via
/// incremental tree splicing, reusing `source_root` directly if any path is
/// empty (`.`).
fn apply_restore_paths(
    cache: &mut TreeCache<'_>,
    current_root: &ObjectId,
    source_root: &ObjectId,
    resolved_paths: &[Vec<u8>],
) -> Result<ObjectId, CliError> {
    if resolved_paths.iter().any(|p| p.is_empty()) {
        return Ok(source_root.clone());
    }
    let budget = TreeBudget::default();
    let mut patches = Vec::with_capacity(resolved_paths.len());
    for path in resolved_paths {
        let patch = match cache.entry_at(source_root, path)? {
            None => TreePatch::Remove,
            Some(entry) => {
                if entry.kind == EntryKind::Directory {
                    if let Some(sub) = cache.try_load(&entry.target)? {
                        let depth = path.split(|&b| b == b'/').count();
                        if cache.subtree_has_leaf(&sub, depth, EmptyDirs::Omit, &budget)? {
                            TreePatch::Set(entry)
                        } else {
                            TreePatch::Remove
                        }
                    } else {
                        TreePatch::Set(entry)
                    }
                } else {
                    TreePatch::Set(entry)
                }
            }
        };
        patches.push((path.clone(), patch));
    }
    cache.splice(current_root, &patches)
}

fn ancestors(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    path.iter()
        .enumerate()
        .filter(|&(_, &b)| b == b'/')
        .filter_map(|(i, _)| path.get(..i))
}

fn render_restore(paths: &[Vec<u8>], report: &CheckoutReport) -> String {
    let mut out = String::new();
    if paths.is_empty() {
        out.push_str("restored all paths\n");
    } else {
        for path in paths {
            if path.is_empty() {
                out.push_str("restored .\n");
            } else {
                out.push_str("restored ");
                out.push_str(&escape(path));
                out.push('\n');
            }
        }
    }
    for rescue in &report.rescues {
        let change: String = rescue.change.render().chars().take(8).collect();
        out.push_str(&format!(
            "rescued {} files into {change}\n",
            rescue.paths.len()
        ));
    }
    for path in &report.unmaterialized {
        out.push_str("unmaterialized ");
        out.push_str(&escape(path));
        out.push('\n');
    }
    for path in &report.pending {
        out.push_str("pending ");
        out.push_str(&escape(path));
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::history::EntryKind;
    use pqvcs_kernel::store::MemoryStore;

    use super::*;
    use crate::wc::state::Entry;
    use crate::wc::tree::{build_tree, flatten};

    fn entry(tag: &[u8]) -> Entry {
        Entry {
            kind: EntryKind::File,
            target: ObjectId::of_encoded(HashAlgorithm::Sha384, tag),
        }
    }

    fn tree(store: &dyn ObjectStore, paths: &[&[u8]]) -> ObjectId {
        let map: BTreeMap<Vec<u8>, Entry> = paths.iter().map(|p| (p.to_vec(), entry(p))).collect();
        build_tree(store, &map).unwrap()
    }

    fn flatten_tree(store: &dyn ObjectStore, root: &ObjectId) -> BTreeMap<Vec<u8>, Entry> {
        let root_tree = Tree::decode(&store.get(root).unwrap()).unwrap();
        let mut flat = BTreeMap::new();
        flatten(store, &root_tree, &mut flat, None, EmptyDirs::Omit).unwrap();
        flat
    }

    #[test]
    fn case_sensitive_keeps_exact_bytes() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let current = tree(&store, &[b"Notes.txt", b"Dir/File.txt"]);
        let source = current.clone();
        let mut cache = TreeCache::new(&store);
        assert_eq!(
            resolve_restore_path(&mut cache, &current, &source, b"Notes.txt", false).unwrap(),
            b"Notes.txt"
        );
        assert_eq!(
            resolve_restore_path(&mut cache, &current, &source, b"Dir", false).unwrap(),
            b"Dir"
        );
        assert_eq!(
            resolve_restore_path(&mut cache, &current, &source, b"", false).unwrap(),
            b""
        );
        assert!(matches!(
            resolve_restore_path(&mut cache, &current, &source, b"notes.txt", false),
            Err(CliError::PathNotFound(ref p)) if p == b"notes.txt"
        ));
        assert!(matches!(
            resolve_restore_path(&mut cache, &current, &source, b"dir", false),
            Err(CliError::PathNotFound(ref p)) if p == b"dir"
        ));
        assert!(matches!(
            resolve_restore_path(&mut cache, &current, &source, b"missing.txt", false),
            Err(CliError::PathNotFound(ref p)) if p == b"missing.txt"
        ));
    }

    #[test]
    fn case_insensitive_resolves_unambiguous_file_dir_deleted_and_added() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let source = tree(&store, &[b"Notes.txt", b"Deleted.txt", b"Dir/Sub/Item.txt"]);
        let current = tree(&store, &[b"Notes.txt", b"Added.txt", b"Dir/Sub/Item.txt"]);
        let mut cache = TreeCache::new(&store);

        assert_eq!(
            resolve_restore_path(&mut cache, &current, &source, b"notes.txt", true).unwrap(),
            b"Notes.txt"
        );
        assert_eq!(
            resolve_restore_path(&mut cache, &current, &source, b"deleted.txt", true).unwrap(),
            b"Deleted.txt"
        );
        assert_eq!(
            resolve_restore_path(&mut cache, &current, &source, b"added.txt", true).unwrap(),
            b"Added.txt"
        );
        assert_eq!(
            resolve_restore_path(&mut cache, &current, &source, b"dir/sub", true).unwrap(),
            b"Dir/Sub"
        );
        assert!(matches!(
            resolve_restore_path(&mut cache, &current, &source, b"missing.txt", true),
            Err(CliError::PathNotFound(ref p)) if p == b"missing.txt"
        ));
        assert_eq!(
            resolve_restore_path(&mut cache, &current, &source, b"", true).unwrap(),
            b""
        );
    }

    #[test]
    fn case_insensitive_prefers_exact_and_rejects_ambiguous_alias() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let source = tree(&store, &[b"Notes.txt", b"notes.txt"]);
        let current = tree(&store, &[b"Notes.txt"]);
        let mut cache = TreeCache::new(&store);

        assert_eq!(
            resolve_restore_path(&mut cache, &current, &source, b"Notes.txt", true).unwrap(),
            b"Notes.txt"
        );
        assert_eq!(
            resolve_restore_path(&mut cache, &current, &source, b"notes.txt", true).unwrap(),
            b"notes.txt"
        );
        let err =
            resolve_restore_path(&mut cache, &current, &source, b"NOTES.TXT", true).unwrap_err();
        assert!(
            matches!(err, CliError::Kernel(KernelError::InvalidParams(msg)) if msg.contains("ambiguous")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn case_insensitive_rejects_deleted_child_under_case_renamed_directory() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let source = tree(&store, &[b"Dir/a.txt", b"Dir/b.txt"]);
        let current = tree(&store, &[b"dir/b.txt"]);
        let mut cache = TreeCache::new(&store);

        let err =
            resolve_restore_path(&mut cache, &current, &source, b"dir/a.txt", true).unwrap_err();
        assert!(
            matches!(err, CliError::Kernel(KernelError::InvalidParams(msg)) if msg.contains("ambiguous")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn case_insensitive_allows_removal_only_alias_under_case_renamed_directory() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let source = tree(&store, &[b"Dir/b.txt"]);
        let current = tree(&store, &[b"dir/b.txt", b"dir/New.txt"]);
        let mut cache = TreeCache::new(&store);

        assert_eq!(
            resolve_restore_path(&mut cache, &current, &source, b"dir/new.txt", true).unwrap(),
            b"dir/New.txt"
        );
    }

    #[test]
    fn case_insensitive_keeps_exact_parent_among_case_distinct_siblings() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let source = tree(&store, &[b"Docs/keep.txt"]);
        let current = tree(&store, &[b"Docs/keep.txt", b"docs/New.txt"]);
        let mut cache = TreeCache::new(&store);

        let err =
            resolve_restore_path(&mut cache, &current, &source, b"Docs/new.txt", true).unwrap_err();
        assert!(
            matches!(err, CliError::PathNotFound(ref p) if p == b"Docs/new.txt"),
            "unexpected error: {err:?}"
        );

        assert_eq!(
            resolve_restore_path(&mut cache, &current, &source, b"docs/new.txt", true).unwrap(),
            b"docs/New.txt"
        );
    }

    #[test]
    fn case_insensitive_tracks_siblings_per_exact_parent() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let source = tree(&store, &[b"Docs/sub/Old.txt", b"docs/Sub/keep.txt"]);
        let current = tree(
            &store,
            &[
                b"Docs/sub/Old.txt",
                b"Docs/sub/New.txt",
                b"docs/Sub/keep.txt",
            ],
        );
        let mut cache = TreeCache::new(&store);

        let resolved =
            resolve_restore_path(&mut cache, &current, &source, b"DOCS/Sub/new.txt", true).unwrap();
        assert_eq!(resolved, b"Docs/sub/New.txt");

        let target_id = apply_restore_paths(&mut cache, &current, &source, &[resolved]).unwrap();
        let target = flatten_tree(&store, &target_id);
        assert!(!target.contains_key(b"Docs/sub/New.txt".as_slice()));
        assert!(target.contains_key(b"docs/Sub/keep.txt".as_slice()));
    }

    #[test]
    fn case_insensitive_rejects_ambiguous_match_across_parents() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let source = tree(&store, &[b"Docs/sub/Old.txt", b"docs/Sub/keep.txt"]);
        let current = tree(
            &store,
            &[
                b"Docs/sub/Old.txt",
                b"Docs/sub/New.txt",
                b"docs/Sub/keep.txt",
                b"docs/Sub/New.txt",
            ],
        );
        let mut cache = TreeCache::new(&store);

        let err = resolve_restore_path(&mut cache, &current, &source, b"DOCS/Sub/new.txt", true)
            .unwrap_err();
        assert!(
            matches!(err, CliError::Kernel(KernelError::InvalidParams(msg)) if msg.contains("ambiguous")),
            "unexpected error: {err:?}"
        );
    }

    struct CountingStore<'a> {
        inner: &'a dyn ObjectStore,
        gets: RefCell<Vec<ObjectId>>,
        puts: RefCell<Vec<ObjectId>>,
    }

    impl<'a> CountingStore<'a> {
        fn new(inner: &'a dyn ObjectStore) -> Self {
            Self {
                inner,
                gets: RefCell::new(Vec::new()),
                puts: RefCell::new(Vec::new()),
            }
        }
    }

    impl ObjectStore for CountingStore<'_> {
        fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
            let id = self.inner.put(encoded)?;
            self.puts.borrow_mut().push(id.clone());
            Ok(id)
        }

        fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
            self.gets.borrow_mut().push(id.clone());
            self.inner.get(id)
        }

        fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
            self.inner.contains(id)
        }
    }

    #[test]
    fn single_file_restore_reads_only_ancestors_and_writes_only_modified_ancestors() {
        let store = MemoryStore::new(HashAlgorithm::Sha384);
        let mut source_map = BTreeMap::new();
        for dir in 0..20 {
            for f in 0..10 {
                let p = format!("pkg_{dir:02}/sub/file_{f:02}.txt").into_bytes();
                source_map.insert(p.clone(), entry(&p));
            }
        }
        let source_root = build_tree(&store, &source_map).unwrap();

        let mut current_map = source_map.clone();
        current_map.insert(b"pkg_00/sub/file_00.txt".to_vec(), entry(b"edited"));
        let current_root = build_tree(&store, &current_map).unwrap();

        let counting = CountingStore::new(&store);
        let mut cache = TreeCache::new(&counting);
        let resolved = resolve_restore_path(
            &mut cache,
            &current_root,
            &source_root,
            b"pkg_00/sub/file_00.txt",
            false,
        )
        .unwrap();
        let target_root =
            apply_restore_paths(&mut cache, &current_root, &source_root, &[resolved]).unwrap();

        assert_eq!(target_root, source_root);
        // Only root, pkg_00, and pkg_00/sub from current and source (6 tree reads total),
        // never any of the 19 untouched sibling packages.
        assert!(
            counting.gets.borrow().len() <= 6,
            "unexpected full-tree reads: {}",
            counting.gets.borrow().len()
        );
        // Only pkg_00/sub, pkg_00, and root are written (3 tree puts).
        assert_eq!(counting.puts.borrow().len(), 3);
    }
}
