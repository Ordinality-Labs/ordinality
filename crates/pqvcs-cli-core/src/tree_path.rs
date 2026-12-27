//! Shared Merkle tree path lookup and unified repository-relative path
//! resolution across CLI commands.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::io;
use std::path::{Component, Path, PathBuf, Prefix};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{check_entry_name, EntryKind, Tree, TreeEntry as KernelTreeEntry};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use crate::error::{CliError, InvalidPathReason};
use crate::helpers::strip_repo_prefix;
use crate::repo::Repo;
use crate::wc::portable::{is_hfs_repository_alias, NameFolding};
use crate::wc::tree::TreeCache;

const AMBIGUOUS_FOLDED_PATH_MSG: &str =
    "ambiguous path differing only in case or Unicode normalization; pass the exact spelling";

/// What a Tree holds at a path: its kind and target. `None` when nothing is
/// there.
pub type TreeEntry = Option<(EntryKind, ObjectId)>;

/// The entry at `names` below the Tree `root`. An empty `names` is the root
/// itself, as a directory. A name that isn't there, or that sits below
/// something that isn't a directory, is `None`.
pub fn lookup(repo: &Repo, root: &ObjectId, names: &[Vec<u8>]) -> Result<TreeEntry, CliError> {
    lookup_in_store(repo.store(), root, names, repo.config().name_folding())
}

/// Store-aware variant of [`lookup`] that reads trees from `store`.
pub fn lookup_in_store(
    store: &dyn ObjectStore,
    root: &ObjectId,
    names: &[Vec<u8>],
    folding: NameFolding,
) -> Result<TreeEntry, CliError> {
    let mut tree_id = root.clone();
    let mut names = names.iter();
    let mut is_root = true;
    loop {
        let Some(name) = names.next() else {
            return Ok(Some((EntryKind::Directory, tree_id)));
        };
        let bytes = store.get(&tree_id)?;
        let tree = match Tree::decode(&bytes) {
            Ok(tree) => tree,
            // A directory entry whose target is another kind of object is a
            // kind mismatch, which reads as nothing there (Requirement 3.6).
            Err(_) if !is_root && !has_tree_tag(&bytes) => return Ok(None),
            // Anything tagged as a Tree that doesn't decode is a damaged
            // object, not a deleted path (Requirement 18.2).
            Err(e) => return Err(KernelError::from(e).into()),
        };
        is_root = false;
        let Some(entry) = lookup_tree_entry(&tree, name, folding)? else {
            return Ok(None);
        };
        if names.len() == 0 {
            return Ok(Some((entry.kind, entry.target.clone())));
        }
        if entry.kind != EntryKind::Directory {
            return Ok(None);
        }
        tree_id = entry.target.clone();
    }
}

/// Cached variant of [`lookup_in_store`] that decodes and reuses intermediate
/// [`Tree`] objects through `cache`, preserving the exact error rules of
/// [`lookup_in_store`].
pub fn lookup_cached(
    cache: &mut TreeCache<'_>,
    root: &ObjectId,
    names: &[Vec<u8>],
    folding: NameFolding,
) -> Result<TreeEntry, CliError> {
    let mut tree_id = root.clone();
    let mut names = names.iter();
    let mut is_root = true;
    loop {
        let Some(name) = names.next() else {
            return Ok(Some((EntryKind::Directory, tree_id)));
        };
        let tree = if is_root {
            cache.load(&tree_id)?
        } else {
            let Some(tree) = cache.load_if_tree(&tree_id)? else {
                return Ok(None);
            };
            tree
        };
        is_root = false;
        let Some(entry) = lookup_tree_entry(&tree, name, folding)? else {
            return Ok(None);
        };
        if names.len() == 0 {
            return Ok(Some((entry.kind, entry.target.clone())));
        }
        if entry.kind != EntryKind::Directory {
            return Ok(None);
        }
        tree_id = entry.target.clone();
    }
}

/// Looks up `name` in `tree`, preferring an exact byte match. When
/// `folding.any()` is `true` and exact lookup misses, scans `tree.entries()`
/// with [`NameFolding::key`], returning `Err(KernelError::InvalidParams)` if
/// two or more siblings share the folded key.
fn lookup_tree_entry<'a>(
    tree: &'a Tree,
    name: &[u8],
    folding: NameFolding,
) -> Result<Option<&'a KernelTreeEntry>, CliError> {
    if let Some(entry) = tree.get(name) {
        return Ok(Some(entry));
    }
    if !folding.any() {
        return Ok(None);
    }
    let key = folding.key(name);
    let mut matched = None;
    for entry in tree.entries() {
        if folding.key(&entry.name) == key {
            if matched.is_some() {
                return Err(CliError::Kernel(KernelError::InvalidParams(
                    AMBIGUOUS_FOLDED_PATH_MSG,
                )));
            }
            matched = Some(entry);
        }
    }
    Ok(matched)
}

/// Returns `true` if `path` equals `prefix` or lies beneath `prefix` on a
/// slash-separated component boundary.
///
/// When `folding.any()` is `false`, uses exact byte comparison with zero
/// allocations. When `folding.any()` is `true`, compares slash-separated
/// components with exact equality first and [`NameFolding::key`] as a fallback.
pub fn path_matches_prefix(path: &[u8], prefix: &[u8], folding: NameFolding) -> bool {
    if prefix.is_empty() {
        return true;
    }
    if path == prefix
        || (path.len() > prefix.len()
            && path.starts_with(prefix)
            && path.get(prefix.len()) == Some(&b'/'))
    {
        return true;
    }
    if !folding.any() {
        return false;
    }
    let mut path_comps = path.split(|&b| b == b'/');
    for want in prefix.split(|&b| b == b'/') {
        let Some(comp) = path_comps.next() else {
            return false;
        };
        if comp != want && folding.key(comp) != folding.key(want) {
            return false;
        }
    }
    true
}

/// Component-slice variant of [`path_matches_prefix`] for filters already split
/// by [`repo_names`].
pub fn path_matches_prefix_components(
    path: &[u8],
    filter: &[Vec<u8>],
    folding: NameFolding,
) -> bool {
    if filter.is_empty() {
        return true;
    }
    if !folding.any() {
        let mut rest = path;
        for (idx, comp) in filter.iter().enumerate() {
            if idx > 0 {
                let Some(after_slash) = rest.strip_prefix(b"/") else {
                    return false;
                };
                rest = after_slash;
            }
            let Some(after_comp) = rest.strip_prefix(comp.as_slice()) else {
                return false;
            };
            rest = after_comp;
        }
        return rest.is_empty() || rest.starts_with(b"/");
    }
    let mut path_comps = path.split(|&b| b == b'/');
    for want in filter {
        let Some(comp) = path_comps.next() else {
            return false;
        };
        if comp != want.as_slice() && folding.key(comp) != folding.key(want) {
            return false;
        }
    }
    true
}

enum PathComponentMatcher {
    Exact(Vec<u8>),
    Folded(Vec<u8>),
}

impl PathComponentMatcher {
    fn matches(&self, comp: &[u8], folding: NameFolding) -> bool {
        match self {
            Self::Exact(exact) => comp == exact.as_slice(),
            Self::Folded(key) => folding.key(comp) == *key,
        }
    }
}

/// Resolves a user-supplied slash-separated `filter` path against `paths`,
/// preferring an exact prefix match and falling back to an unambiguous
/// folded prefix match when `folding.any()` is `true`.
///
/// Returns `Ok(None)` when no path matches, `Ok(Some(resolved))` with the
/// canonical spelling in `paths` when a unique prefix matches, or
/// `Err(KernelError::InvalidParams)` when multiple folded-variant spellings match.
pub fn resolve_path_filter<'a, I>(
    paths: I,
    filter: &[u8],
    folding: NameFolding,
) -> Result<Option<Vec<u8>>, CliError>
where
    I: IntoIterator<Item = &'a [u8]> + Clone,
{
    if filter.is_empty() {
        return Ok(Some(Vec::new()));
    }
    if paths
        .clone()
        .into_iter()
        .any(|path| path_matches_prefix(path, filter, NameFolding::default()))
    {
        return Ok(Some(filter.to_vec()));
    }
    if !folding.any() {
        return Ok(None);
    }

    let wanted = build_path_matchers(paths.clone(), filter, folding);
    let mut spellings = BTreeSet::new();
    for path in paths {
        if let Some(spelling) = folded_path_prefix(path, &wanted, folding) {
            spellings.insert(spelling.to_vec());
        }
    }
    match spellings.len() {
        0 => Ok(None),
        1 => Ok(spellings.into_iter().next()),
        _ => Err(CliError::Kernel(KernelError::InvalidParams(
            AMBIGUOUS_FOLDED_PATH_MSG,
        ))),
    }
}

fn build_path_matchers<'a, I>(
    paths: I,
    filter: &[u8],
    folding: NameFolding,
) -> Vec<PathComponentMatcher>
where
    I: IntoIterator<Item = &'a [u8]> + Clone,
{
    let mut out = Vec::new();
    for comp in filter.split(|&b| b == b'/') {
        let key = folding.key(comp);
        let pinned = has_sibling_folded_variant(paths.clone(), &out, comp, &key, folding);
        out.push(if pinned {
            PathComponentMatcher::Exact(comp.to_vec())
        } else {
            PathComponentMatcher::Folded(key)
        });
    }
    out
}

fn has_sibling_folded_variant<'a, I>(
    paths: I,
    parents: &[PathComponentMatcher],
    comp: &[u8],
    key: &[u8],
    folding: NameFolding,
) -> bool
where
    I: IntoIterator<Item = &'a [u8]>,
{
    let mut seen: BTreeMap<&'a [u8], (bool, bool)> = BTreeMap::new();
    for path in paths {
        let Some((prefix, found)) = path_component_after(path, parents, folding) else {
            continue;
        };
        let is_exact = found == comp;
        if !is_exact && folding.key(found).as_slice() != key {
            continue;
        }
        let flags = seen.entry(prefix).or_insert((false, false));
        if is_exact {
            flags.0 = true;
        } else {
            flags.1 = true;
        }
        if flags.0 && flags.1 {
            return true;
        }
    }
    false
}

fn path_component_after<'a>(
    path: &'a [u8],
    parents: &[PathComponentMatcher],
    folding: NameFolding,
) -> Option<(&'a [u8], &'a [u8])> {
    let mut start = 0usize;
    for parent in parents {
        let rest = path.get(start..)?;
        let sep = rest.iter().position(|&b| b == b'/')?;
        let end = start.saturating_add(sep);
        if !parent.matches(path.get(start..end)?, folding) {
            return None;
        }
        start = end.saturating_add(1);
    }
    let rest = path.get(start..)?;
    let len = rest.iter().position(|&b| b == b'/').unwrap_or(rest.len());
    let prefix = path.get(..start.saturating_sub(1))?;
    Some((prefix, rest.get(..len)?))
}

fn folded_path_prefix<'a>(
    path: &'a [u8],
    wanted: &[PathComponentMatcher],
    folding: NameFolding,
) -> Option<&'a [u8]> {
    let mut start = 0usize;
    for (i, want) in wanted.iter().enumerate() {
        let rest = path.get(start..)?;
        let sep = rest.iter().position(|&b| b == b'/');
        let end = start.saturating_add(sep.unwrap_or(rest.len()));
        let comp = path.get(start..end)?;
        if !want.matches(comp, folding) {
            return None;
        }
        if i.saturating_add(1) == wanted.len() {
            return path.get(..end);
        }
        sep?;
        start = end.saturating_add(1);
    }
    None
}

/// Whether `bytes` start with the Tree domain tag.
fn has_tree_tag(bytes: &[u8]) -> bool {
    bytes
        .strip_prefix(Tree::TAG.name().as_bytes())
        .is_some_and(|rest| rest.first() == Some(&0))
}

/// Converts user paths to repository-relative, `/`-separated byte paths.
///
/// Relative, Windows root-relative, Windows drive-relative, and unnormalized
/// absolute paths are resolved against `cwd` and lexically normalized before
/// matching `repo.root()`. An empty byte vector names the repository root.
pub fn paths_for_repo(
    repo: &Repo,
    cwd: &Path,
    paths: &[PathBuf],
) -> Result<Vec<Vec<u8>>, CliError> {
    let folding = repo.config().name_folding();
    paths
        .iter()
        .map(|path| repo_path(repo.root(), cwd, path, folding))
        .collect()
}

/// Converts a single user path to a repository-relative, `/`-separated byte
/// path. An empty byte vector names the repository root.
fn repo_path(
    root: &Path,
    cwd: &Path,
    path: &Path,
    folding: NameFolding,
) -> Result<Vec<u8>, CliError> {
    let parts = repo_names(root, cwd, path, folding)?;
    let mut out = Vec::new();
    for part in parts {
        if !out.is_empty() {
            out.push(b'/');
        }
        out.extend_from_slice(&part);
    }
    Ok(out)
}

/// The path's components below the Working_Copy root, as the validated names a
/// Tree uses.
///
/// Resolves relative, Windows root-relative, Windows drive-relative (matching
/// `cwd`'s drive without consulting the process working directory), and
/// unnormalized absolute paths against `cwd`, collapses `.` and `..` segments
/// before stripping `root`, and validates each component with
/// [`check_entry_name`] and [`is_hfs_repository_alias`].
pub fn repo_names(
    root: &Path,
    cwd: &Path,
    path: &Path,
    folding: NameFolding,
) -> Result<Vec<Vec<u8>>, CliError> {
    let outside = || CliError::invalid_path(path, InvalidPathReason::OutsideRepository);
    let target = resolve_target_path(cwd, path)
        .map_err(|e| CliError::io(path, e))?
        .ok_or_else(outside)?;
    let abs_root = std::path::absolute(root).map_err(|e| CliError::io(root, e))?;
    let norm_root = normalize(&abs_root).ok_or_else(outside)?;
    let relative = strip_repo_prefix(&target, &norm_root, folding).ok_or_else(outside)?;
    let mut parts = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(name) => {
                let bytes = name_bytes(name).ok_or_else(|| {
                    CliError::invalid_path(path, InvalidPathReason::InvalidUnicode)
                })?;
                if check_entry_name(&bytes).is_err() {
                    return Err(CliError::invalid_path(
                        path,
                        InvalidPathReason::InvalidTreeEntryName,
                    ));
                }
                if is_hfs_repository_alias(&bytes) {
                    return Err(CliError::invalid_path(
                        path,
                        InvalidPathReason::RepositoryAlias,
                    ));
                }
                parts.push(bytes);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(outside());
            }
        }
    }
    Ok(parts)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LexicalSegment<T> {
    CurDir,
    ParentDir,
    Normal(T),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum LexicalResolve<P, T> {
    Resolved { prefix: Option<P>, segments: Vec<T> },
    EscapedRoot,
    OtherDrive,
}

#[derive(Debug)]
struct SplitPath<'a> {
    prefix: Option<&'a OsStr>,
    disk_drive: Option<u8>,
    cwd_drive: Option<u8>,
    has_root: bool,
    segments: Vec<LexicalSegment<&'a OsStr>>,
}

fn split_path(path: &Path) -> SplitPath<'_> {
    let mut prefix = None;
    let mut disk_drive = None;
    let mut cwd_drive = None;
    let mut has_root = false;
    let mut segments = Vec::new();

    for component in path.components() {
        match component {
            Component::Prefix(p) => {
                prefix = Some(p.as_os_str());
                match p.kind() {
                    Prefix::Disk(d) => {
                        disk_drive = Some(d);
                        cwd_drive = Some(d);
                    }
                    Prefix::VerbatimDisk(d) => {
                        cwd_drive = Some(d);
                    }
                    _ => {}
                }
            }
            Component::RootDir => {
                has_root = true;
            }
            Component::CurDir => segments.push(LexicalSegment::CurDir),
            Component::ParentDir => segments.push(LexicalSegment::ParentDir),
            Component::Normal(name) => segments.push(LexicalSegment::Normal(name)),
        }
    }

    SplitPath {
        prefix,
        disk_drive,
        cwd_drive,
        has_root,
        segments,
    }
}

fn normalize_segments<T>(
    base: Vec<T>,
    extra: impl IntoIterator<Item = LexicalSegment<T>>,
) -> Option<Vec<T>> {
    let mut out = base;
    for seg in extra {
        match seg {
            LexicalSegment::CurDir => {}
            LexicalSegment::ParentDir => {
                out.pop()?;
            }
            LexicalSegment::Normal(name) => out.push(name),
        }
    }
    Some(out)
}

fn resolve_lexical<P, T>(
    cwd_prefix: Option<P>,
    cwd_drive: Option<u8>,
    cwd_segments: impl IntoIterator<Item = LexicalSegment<T>>,
    path_prefix: Option<P>,
    path_disk_drive: Option<u8>,
    path_has_root: bool,
    path_segments: impl IntoIterator<Item = LexicalSegment<T>>,
) -> LexicalResolve<P, T> {
    match (path_prefix, path_has_root) {
        // Absolute path with prefix + root (e.g. `C:\other\..\repo\a`, `\\?\C:\repo\a`, `\\server\share\a`).
        (Some(prefix), true) => match normalize_segments(Vec::new(), path_segments) {
            Some(segments) => LexicalResolve::Resolved {
                prefix: Some(prefix),
                segments,
            },
            None => LexicalResolve::EscapedRoot,
        },
        // Drive-relative path (e.g. `C:src\main.rs`, `c:..\lib.rs`, or bare `C:`).
        (Some(_), false) => match (path_disk_drive, cwd_drive) {
            (Some(p_drive), Some(c_drive)) if p_drive.eq_ignore_ascii_case(&c_drive) => {
                let Some(base) = normalize_segments(Vec::new(), cwd_segments) else {
                    return LexicalResolve::EscapedRoot;
                };
                match normalize_segments(base, path_segments) {
                    Some(segments) => LexicalResolve::Resolved {
                        prefix: cwd_prefix,
                        segments,
                    },
                    None => LexicalResolve::EscapedRoot,
                }
            }
            _ => LexicalResolve::OtherDrive,
        },
        // Unix absolute (`/tmp/other/../repo/a`) or Windows root-relative (`\repo\src\main.rs`).
        (None, true) => match normalize_segments(Vec::new(), path_segments) {
            Some(segments) => LexicalResolve::Resolved {
                prefix: cwd_prefix,
                segments,
            },
            None => LexicalResolve::EscapedRoot,
        },
        // Relative path (`a/b`, `./a`, `../b`, or empty `""`).
        (None, false) => {
            let Some(base) = normalize_segments(Vec::new(), cwd_segments) else {
                return LexicalResolve::EscapedRoot;
            };
            match normalize_segments(base, path_segments) {
                Some(segments) => LexicalResolve::Resolved {
                    prefix: cwd_prefix,
                    segments,
                },
                None => LexicalResolve::EscapedRoot,
            }
        }
    }
}

fn rebuild_path(prefix: Option<&OsStr>, has_root: bool, segments: Vec<&OsStr>) -> PathBuf {
    let mut out = PathBuf::new();
    if let Some(p) = prefix {
        out.push(p);
    }
    if has_root {
        out.push(Component::RootDir.as_os_str());
    }
    for seg in segments {
        out.push(seg);
    }
    out
}

/// Resolves `path` against `cwd` and lexically normalizes `.` and `..`
/// segments. Returns `Ok(None)` if a `..` segment escapes above the root.
fn resolve_target_path(cwd: &Path, path: &Path) -> io::Result<Option<PathBuf>> {
    let abs_cwd = std::path::absolute(cwd)?;
    let cwd_split = split_path(&abs_cwd);
    let path_split = split_path(path);

    match resolve_lexical(
        cwd_split.prefix,
        cwd_split.cwd_drive,
        cwd_split.segments,
        path_split.prefix,
        path_split.disk_drive,
        path_split.has_root,
        path_split.segments,
    ) {
        LexicalResolve::Resolved { prefix, segments } => {
            let has_root = cwd_split.has_root || path_split.has_root;
            Ok(Some(rebuild_path(prefix, has_root, segments)))
        }
        LexicalResolve::EscapedRoot => Ok(None),
        LexicalResolve::OtherDrive => {
            let abs_path = std::path::absolute(path)?;
            Ok(normalize(&abs_path))
        }
    }
}

/// `path` with `.` removed and each `..` cancelling the name before it, or
/// `None` if a `..` would go above the root.
fn normalize(path: &Path) -> Option<PathBuf> {
    let split = split_path(path);
    let segments = normalize_segments(Vec::new(), split.segments)?;
    Some(rebuild_path(split.prefix, split.has_root, segments))
}

/// A file name as the bytes a Tree stores: the OS bytes on Unix, UTF-8 on
/// Windows (Requirement 10.6).
#[cfg(unix)]
fn name_bytes(name: &OsStr) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    Some(name.as_bytes().to_vec())
}

/// See the Unix version.
#[cfg(not(unix))]
fn name_bytes(name: &OsStr) -> Option<Vec<u8>> {
    name.to_str().map(|s| s.as_bytes().to_vec())
}

#[cfg(test)]
mod tests;
