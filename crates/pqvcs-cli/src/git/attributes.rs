//! Git attributes used at the import and export boundary.

use std::borrow::Cow;
use std::collections::{hash_map::Entry, HashMap};
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::rc::Rc;

use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitId, GitObjectType};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{check_entry_name, EntryKind, Tree};
use pqvcs_kernel::regular_file::{read_bounded, read_bounded_following_symlinks, BoundedFile};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::config::{Eol, GitConfig};
use super::objects::{parse_tree, CatFile};
use super::MAX_ATTRIBUTES_FILE_BYTES;
use crate::repo::Repo;
use crate::wc::ignore::IgnoreRules;
use crate::wc::portable::is_hfs_repository_alias;
use crate::wc::tree::{join, TreeBudget, TreeStats};
use crate::CliError;

/// Parsed attribute rules for one tree.
#[derive(Debug)]
pub struct Attributes {
    files: HashMap<Vec<u8>, Vec<Rule>>,
    tree_files: Vec<(Vec<u8>, Vec<u8>)>,
    info: Vec<Rule>,
    macros: HashMap<Vec<u8>, Vec<Assignment>>,
    ignore_case: bool,
}

/// The effective Git text attribute.
#[derive(Debug, PartialEq, Eq)]
pub enum Text {
    /// Explicitly treat the file as text.
    Set,
    /// Do not treat the file as text.
    Unset,
    /// Detect whether the file is text by its contents.
    Auto,
    /// No explicit text attribute applies.
    Unspecified,
}

/// The legacy Git crlf attribute.
#[derive(Debug, PartialEq, Eq)]
pub enum CrlfAttr {
    /// Normalize line endings.
    Set,
    /// Do not normalize line endings.
    Unset,
    /// Normalize only on input.
    Input,
}

/// The attributes affecting conversion for one path.
#[derive(Debug, PartialEq, Eq)]
pub struct PathAttrs {
    /// The file's text treatment.
    pub text: Text,
    /// An explicit checkout line ending.
    pub eol: Option<Eol>,
    /// A legacy line-ending attribute.
    pub crlf: Option<CrlfAttr>,
    /// Whether a Git filter applies.
    pub filter: bool,
    /// Whether Git ident conversion applies.
    pub ident: bool,
    /// Whether Git working-tree encoding conversion applies.
    pub encoding: bool,
}

#[derive(Debug)]
struct Rule {
    matcher: IgnoreRules,
    assignments: Vec<Assignment>,
}

#[derive(Debug)]
struct Assignment {
    name: Vec<u8>,
    value: Value,
}

#[derive(Debug)]
enum Value {
    Set,
    Unset,
    Reset,
    String(Vec<u8>),
}

type Values<'a> = HashMap<&'a [u8], &'a Value>;

#[derive(Clone, Debug)]
struct OrdTreeAttrScan {
    stats: TreeStats,
    /// Relative directory paths (empty for this subtree's root) and blob IDs
    /// of `.gitattributes` files inside this subtree, in deterministic order.
    attr_files: Vec<(Vec<u8>, ObjectId)>,
}

#[cfg(test)]
std::thread_local! {
    static DISK_ATTRIBUTE_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static ORD_ATTR_TREE_DECODES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn record_disk_attribute_read() {
    DISK_ATTRIBUTE_READS.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(test)]
pub(super) fn take_disk_attribute_reads() -> usize {
    DISK_ATTRIBUTE_READS.with(|count| count.replace(0))
}

#[cfg(test)]
fn record_ord_attr_tree_decode() {
    ORD_ATTR_TREE_DECODES.with(|count| count.set(count.get().saturating_add(1)));
}

#[cfg(test)]
pub(super) fn take_ord_attr_tree_decodes() -> usize {
    ORD_ATTR_TREE_DECODES.with(|count| count.replace(0))
}

fn append_child_attrs(
    out: &mut Vec<(Vec<u8>, ObjectId)>,
    child_name: &[u8],
    child_attrs: &[(Vec<u8>, ObjectId)],
) {
    for (rel_dir, blob_id) in child_attrs {
        let dir = if rel_dir.is_empty() {
            child_name.to_vec()
        } else {
            join(child_name, rel_dir)
        };
        out.push((dir, blob_id.clone()));
    }
}

/// Validates that the expanded Ordinality tree rooted at `root_id` fits within
/// [`TreeBudget`] while collecting `.gitattributes` entries in a single
/// post-order DAG traversal, memoizing per-subtree [`TreeStats`] and
/// `.gitattributes` findings in `cache`.
fn scan_ord_tree(
    store: &dyn ObjectStore,
    root_id: &ObjectId,
    prefix: &[u8],
    cache: &mut HashMap<ObjectId, OrdTreeAttrScan>,
) -> Result<(), CliError> {
    struct Frame {
        id: ObjectId,
        parent_name: Option<Vec<u8>>,
        depth: usize,
        stats: TreeStats,
        attr_files: Vec<(Vec<u8>, ObjectId)>,
        pending_dirs: Vec<(Vec<u8>, ObjectId)>,
    }

    let initial_depth = if prefix.is_empty() {
        0
    } else {
        prefix.split(|&b| b == b'/').count()
    };
    if let Some(cached) = cache.get(root_id) {
        cached.stats.check_at(initial_depth, prefix.len())?;
        return Ok(());
    }
    let budget = TreeBudget::default();
    let enter =
        |id: ObjectId, parent_name: Option<Vec<u8>>, depth: usize| -> Result<Frame, CliError> {
            budget.check_depth(depth)?;
            #[cfg(test)]
            record_ord_attr_tree_decode();
            let tree = Tree::decode(&store.get(&id)?).map_err(KernelError::from)?;
            let mut stats = TreeStats::default();
            let mut attr_files = Vec::new();
            let mut pending_dirs = Vec::new();
            for entry in tree.entries() {
                match entry.kind {
                    EntryKind::Directory => {
                        pending_dirs.push((entry.name.clone(), entry.target.clone()));
                    }
                    EntryKind::File | EntryKind::Executable if entry.name == b".gitattributes" => {
                        stats.add_entry(entry.name.len(), None)?;
                        attr_files.push((Vec::new(), entry.target.clone()));
                    }
                    _ => {
                        stats.add_entry(entry.name.len(), None)?;
                    }
                }
            }
            pending_dirs.reverse();
            Ok(Frame {
                id,
                parent_name,
                depth,
                stats,
                attr_files,
                pending_dirs,
            })
        };

    let mut stack = vec![enter(root_id.clone(), None, initial_depth)?];
    loop {
        let mut next_child = None;
        {
            let Some(frame) = stack.last_mut() else {
                return Ok(());
            };
            while let Some((name, child_id)) = frame.pending_dirs.pop() {
                let child_depth = frame.depth.saturating_add(1);
                budget.check_depth(child_depth)?;
                if let Some(child_scan) = cache.get(&child_id) {
                    child_scan.stats.check_at(child_depth, 0)?;
                    frame.stats.add_entry(name.len(), Some(child_scan.stats))?;
                    append_child_attrs(&mut frame.attr_files, &name, &child_scan.attr_files);
                    continue;
                }
                next_child = Some((name, child_id, child_depth));
                break;
            }
        }
        if let Some((name, child_id, child_depth)) = next_child {
            stack.push(enter(child_id, Some(name), child_depth)?);
            continue;
        }
        let Some(frame) = stack.pop() else {
            return Ok(());
        };
        let scan = OrdTreeAttrScan {
            stats: frame.stats,
            attr_files: frame.attr_files,
        };
        if let Some(parent) = stack.last_mut() {
            if let Some(name) = frame.parent_name {
                parent.stats.add_entry(name.len(), Some(scan.stats))?;
                append_child_attrs(&mut parent.attr_files, &name, &scan.attr_files);
            }
            cache.insert(frame.id, scan);
        } else {
            scan.stats.check_at(initial_depth, prefix.len())?;
            cache.insert(frame.id, scan);
            return Ok(());
        }
    }
}

/// Session-scoped attribute loader that reads disk attribute files once,
/// unifies Ordinality tree budget validation with `.gitattributes` collection,
/// and caches resolved [`Attributes`] by root tree [`ObjectId`].
pub(crate) struct AttributesLoader {
    repo_root: PathBuf,
    attributes_file: Option<PathBuf>,
    ignore_case: bool,
    disk_attrs: Option<(Vec<u8>, Vec<u8>)>,
    subtree_cache: HashMap<ObjectId, OrdTreeAttrScan>,
    blob_cache: HashMap<ObjectId, Vec<u8>>,
    resolved: HashMap<ObjectId, Rc<Attributes>>,
}

impl AttributesLoader {
    /// Creates a new session-scoped loader for `repo` and `cfg`.
    pub(crate) fn new(repo: &Repo, cfg: &GitConfig) -> Self {
        Self {
            repo_root: repo.root().to_path_buf(),
            attributes_file: cfg.attributes_file.clone(),
            ignore_case: cfg.ignorecase,
            disk_attrs: None,
            subtree_cache: HashMap::new(),
            blob_cache: HashMap::new(),
            resolved: HashMap::new(),
        }
    }

    fn ensure_disk_attrs(&mut self) -> Result<(), CliError> {
        if self.disk_attrs.is_some() {
            return Ok(());
        }
        let global = match &self.attributes_file {
            Some(file) => read_optional(&self.repo_root.join(file), true)?,
            None => Vec::new(),
        };
        let info = read_optional(&self.repo_root.join(".git/info/attributes"), false)?;
        self.disk_attrs = Some((global, info));
        Ok(())
    }

    /// Validates an Ordinality tree against [`TreeBudget`] using the shared
    /// post-order scan cache.
    pub(crate) fn validate_tree_budget(
        &mut self,
        store: &dyn ObjectStore,
        tree: &ObjectId,
        prefix: &[u8],
    ) -> Result<(), CliError> {
        scan_ord_tree(store, tree, prefix, &mut self.subtree_cache)
    }

    fn build_for_tree(&mut self, repo: &Repo, tree: &ObjectId) -> Result<Attributes, CliError> {
        scan_ord_tree(repo.store(), tree, b"", &mut self.subtree_cache)?;
        self.ensure_disk_attrs()?;
        let (global, info) = self
            .disk_attrs
            .as_ref()
            .map_or((&[][..], &[][..]), |(g, i)| (g.as_slice(), i.as_slice()));
        let mut attrs = Attributes::new(self.ignore_case);
        if !global.is_empty() {
            attrs.add_file(b"", global);
        }
        let attr_files = self
            .subtree_cache
            .get(tree)
            .map(|scan| scan.attr_files.clone())
            .unwrap_or_default();
        for (dir, blob_id) in attr_files {
            let contents = match self.blob_cache.entry(blob_id.clone()) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(slot) => slot.insert(read_file(repo.store(), &blob_id)?),
            };
            attrs.add_file(&dir, contents);
            attrs.tree_files.push((dir, contents.clone()));
        }
        attrs.info = attrs.parse(info, true);
        Ok(attrs)
    }

    /// Loads and caches [`Attributes`] for `tree`.
    pub(crate) fn load(
        &mut self,
        repo: &Repo,
        tree: &ObjectId,
    ) -> Result<Rc<Attributes>, CliError> {
        if let Some(cached) = self.resolved.get(tree) {
            return Ok(Rc::clone(cached));
        }
        let attrs = Rc::new(self.build_for_tree(repo, tree)?);
        self.resolved.insert(tree.clone(), Rc::clone(&attrs));
        Ok(attrs)
    }
}

impl Attributes {
    /// Loads rules from the tree and Git's attribute files.
    pub fn from_tree(repo: &Repo, tree: &ObjectId, cfg: &GitConfig) -> Result<Self, CliError> {
        AttributesLoader::new(repo, cfg).build_for_tree(repo, tree)
    }

    /// Loads rules from a raw Git tree (such as a staged index tree) and Git's
    /// attribute files, skipping entries that `ord` cannot represent.
    pub(crate) fn from_git_tree(
        repo: &Repo,
        reader: &mut CatFile,
        tree: &GitId,
        cfg: &GitConfig,
    ) -> Result<Self, CliError> {
        let mut attrs = Self::new(cfg.ignorecase);
        if let Some(file) = &cfg.attributes_file {
            attrs.add_file(b"", &read_optional(&repo.root().join(file), true)?);
        }
        let mut pending = vec![(Vec::new(), tree.clone(), 0usize)];
        let mut budget = TreeBudget::default();
        while let Some((dir, id, depth)) = pending.pop() {
            let body = match reader.read(&id)? {
                Some((GitObjectType::Tree, body)) => body,
                Some(_) => {
                    return Err(CliError::GitData(
                        "unexpected object type in staged Git tree",
                    ))
                }
                None => return Err(CliError::GitData("staged Git tree object is missing")),
            };
            let entries = parse_tree(cfg.object_format, &body)?;
            budget.enter_raw(
                depth,
                dir.len(),
                entries.iter().map(|entry| entry.name.len()),
            )?;
            for entry in entries {
                if check_entry_name(&entry.name).is_err() || is_hfs_repository_alias(&entry.name) {
                    continue;
                }
                match entry.mode {
                    0o040000 => {
                        pending.push((join(&dir, &entry.name), entry.id, depth.saturating_add(1)));
                    }
                    0o100644 | 0o100664 | 0o100755 if entry.name == b".gitattributes" => {
                        let contents = match reader.read(&entry.id)? {
                            Some((GitObjectType::Blob, body)) => body,
                            Some(_) => {
                                return Err(CliError::GitData(
                                    "unexpected object type in staged Git tree",
                                ))
                            }
                            None => {
                                return Err(CliError::GitData("staged Git tree object is missing"))
                            }
                        };
                        attrs.add_file(&dir, &contents);
                        attrs.tree_files.push((dir.clone(), contents));
                    }
                    _ => {}
                }
            }
        }
        attrs.info = attrs.parse(
            &read_optional(&repo.root().join(".git/info/attributes"), false)?,
            true,
        );
        Ok(attrs)
    }

    /// The raw `.gitattributes` files of the tree, keyed by their directory
    /// (empty for the root, otherwise `/`-separated without a trailing `/`).
    pub fn tree_files(&self) -> &[(Vec<u8>, Vec<u8>)] {
        &self.tree_files
    }

    /// Resolves attributes independently, from highest to lowest precedence.
    pub fn for_path(&self, path: &[u8]) -> Result<PathAttrs, CliError> {
        let normalized = matcher_bytes(path, self.ignore_case);
        let mut values = Values::new();
        self.collect(&self.info, &normalized, &mut values);
        for (offset, &byte) in path.iter().enumerate().rev() {
            if byte != b'/' {
                continue;
            }
            if let (Some(dir), Some(relative)) = (
                path.get(..offset),
                normalized.get(offset.saturating_add(1)..),
            ) {
                if let Some(rules) = self.files.get(dir) {
                    self.collect(rules, relative, &mut values);
                }
            }
        }
        if let Some(root) = self.files.get(b"".as_slice()) {
            self.collect(root, &normalized, &mut values);
        }
        Ok(path_attrs(&values))
    }

    fn new(ignore_case: bool) -> Self {
        let mut attrs = Self {
            files: HashMap::new(),
            tree_files: Vec::new(),
            info: Vec::new(),
            macros: HashMap::new(),
            ignore_case,
        };
        attrs.add_file(b"", b"[attr]binary -diff -merge -text");
        attrs
    }

    fn add_file(&mut self, dir: &[u8], contents: &[u8]) {
        let rules = self.parse(contents, dir.is_empty());
        if !rules.is_empty() {
            self.files.entry(dir.to_vec()).or_default().extend(rules);
        }
    }

    fn parse(&mut self, contents: &[u8], allow_macros: bool) -> Vec<Rule> {
        let mut rules = Vec::new();
        let contents = contents.strip_prefix(b"\xef\xbb\xbf").unwrap_or(contents);
        for line in contents.split(|&byte| byte == b'\n') {
            let Some((pattern, fields)) = pattern_and_fields(line) else {
                continue;
            };
            let Some(assignments) = fields
                .split(|byte| blank(*byte))
                .filter(|word| !word.is_empty())
                .map(assignment)
                .collect::<Option<Vec<_>>>()
            else {
                continue;
            };
            if let Some(name) = pattern.strip_prefix(b"[attr]") {
                if allow_macros && valid_name(name) {
                    self.macros.insert(name.to_vec(), assignments);
                }
            } else if !pattern.starts_with(b"!") && !assignments.is_empty() {
                let matcher = pattern_matcher(&pattern, self.ignore_case);
                rules.push(Rule {
                    matcher,
                    assignments,
                });
            }
        }
        rules
    }

    fn collect<'a>(&'a self, rules: &'a [Rule], path: &[u8], values: &mut Values<'a>) {
        for rule in rules.iter().rev() {
            if !rule.matcher.is_ignored_entry(path, false) {
                continue;
            }
            let mut pending: Vec<_> = rule.assignments.iter().collect();
            while let Some(attr) = pending.pop() {
                if let Entry::Vacant(slot) = values.entry(&attr.name) {
                    slot.insert(&attr.value);
                    if matches!(attr.value, Value::Set) {
                        if let Some(body) = self.macros.get(&attr.name) {
                            pending.extend(body);
                        }
                    }
                }
            }
        }
    }
}

fn read_optional(path: &Path, follow_symlinks: bool) -> Result<Vec<u8>, CliError> {
    #[cfg(test)]
    record_disk_attribute_read();
    let read = if follow_symlinks {
        read_bounded_following_symlinks(path, MAX_ATTRIBUTES_FILE_BYTES)
    } else {
        read_bounded(path, MAX_ATTRIBUTES_FILE_BYTES)
    };
    match read {
        Ok(BoundedFile::Bytes(bytes)) => Ok(bytes),
        Ok(BoundedFile::NotFound) => Ok(Vec::new()),
        Ok(BoundedFile::NotRegular) => Err(CliError::Io {
            path: path.to_owned(),
            source: io::Error::new(ErrorKind::InvalidData, "expected a regular file"),
        }),
        Ok(BoundedFile::TooLarge) => Err(CliError::Io {
            path: path.to_owned(),
            source: io::Error::new(
                ErrorKind::InvalidData,
                "Git attributes file exceeds size limit",
            ),
        }),
        Err(source) => Err(CliError::Io {
            path: path.to_owned(),
            source,
        }),
    }
}

fn blank(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

fn pattern_and_fields(line: &[u8]) -> Option<(Cow<'_, [u8]>, &[u8])> {
    let start = line.iter().position(|&byte| !blank(byte))?;
    let line = line.get(start..)?;
    if line.starts_with(b"#") {
        return None;
    }
    if let Some(rest) = line.strip_prefix(b"\"") {
        if let Some((pattern, fields)) = unquote(rest) {
            return Some((Cow::Owned(pattern), fields));
        }
    }
    let end = line
        .iter()
        .position(|&byte| blank(byte))
        .unwrap_or(line.len());
    let (pattern, fields) = line.split_at_checked(end)?;
    Some((Cow::Borrowed(pattern), fields))
}

fn unquote(mut rest: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    let mut pattern = Vec::new();
    while let Some((&byte, tail)) = rest.split_first() {
        rest = tail;
        match byte {
            b'"' => return Some((pattern, rest)),
            b'\\' => {
                let (&escape, tail) = rest.split_first()?;
                rest = tail;
                pattern.push(match escape {
                    b'"' | b'\\' => escape,
                    b'a' => 7,
                    b'b' => 8,
                    b't' => b'\t',
                    b'n' => b'\n',
                    b'v' => 11,
                    b'f' => 12,
                    b'r' => b'\r',
                    b'0'..=b'3' => {
                        let [middle @ b'0'..=b'7', last @ b'0'..=b'7', tail @ ..] = rest else {
                            return None;
                        };
                        rest = tail;
                        ((escape & 3) << 6) | ((middle & 7) << 3) | (last & 7)
                    }
                    _ => return None,
                });
            }
            _ => pattern.push(byte),
        }
    }
    None
}

/// The M2 matcher reads pattern *lines*. NUL cannot occur in a path, so it
/// can stand for a quoted newline on both sides without splitting a rule.
fn matcher_bytes(bytes: &[u8], ignore_case: bool) -> Cow<'_, [u8]> {
    if !bytes.contains(&b'\n') && !(ignore_case && bytes.iter().any(u8::is_ascii_uppercase)) {
        return Cow::Borrowed(bytes);
    }
    Cow::Owned(
        bytes
            .iter()
            .map(|&byte| match byte {
                b'\n' => 0,
                _ if ignore_case => byte.to_ascii_lowercase(),
                _ => byte,
            })
            .collect(),
    )
}

fn pattern_matcher(pattern: &[u8], ignore_case: bool) -> IgnoreRules {
    let mut line = Vec::new();
    if pattern.starts_with(b"#") || pattern.starts_with(b"\xef\xbb\xbf") {
        line.push(b'\\');
    }
    line.extend_from_slice(&matcher_bytes(pattern, ignore_case));
    if let Some(prefix) = pattern.strip_suffix(b" ") {
        let escapes = prefix
            .iter()
            .rev()
            .take_while(|&&byte| byte == b'\\')
            .count();
        if escapes.is_multiple_of(2) {
            line.pop();
            line.extend_from_slice(b"\\ ");
        }
    } else if pattern.ends_with(b"\r") {
        line.push(b' ');
    }
    let mut matcher = IgnoreRules::new();
    matcher.add_file(b"", &line);
    matcher
}

fn valid_name(name: &[u8]) -> bool {
    !name.is_empty()
        && !name.starts_with(b"-")
        && name
            .iter()
            .all(|&byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn assignment(word: &[u8]) -> Option<Assignment> {
    let mut parts = word.splitn(2, |&byte| byte == b'=');
    let key = parts.next()?;
    let (name, value) = if let Some(name) = key.strip_prefix(b"!") {
        (name, Value::Reset)
    } else if let Some(name) = key.strip_prefix(b"-") {
        (name, Value::Unset)
    } else {
        (
            key,
            parts
                .next()
                .map_or(Value::Set, |v| Value::String(v.to_vec())),
        )
    };
    valid_name(name).then(|| Assignment {
        name: name.to_vec(),
        value,
    })
}

fn path_attrs(values: &Values<'_>) -> PathAttrs {
    let get = |name: &[u8]| values.get(name).copied();
    let active = |name: &[u8]| matches!(get(name), Some(Value::Set | Value::String(_)));
    let mut crlf = match get(b"crlf") {
        Some(Value::Set) => Some(CrlfAttr::Set),
        Some(Value::Unset) => Some(CrlfAttr::Unset),
        Some(Value::String(value)) if value == b"input" => Some(CrlfAttr::Input),
        _ => None,
    };
    let text = match get(b"text") {
        Some(Value::Set) => Text::Set,
        Some(Value::Unset) => Text::Unset,
        Some(Value::String(value)) if value == b"auto" => Text::Auto,
        Some(Value::String(value)) if value == b"input" => {
            crlf = Some(CrlfAttr::Input);
            Text::Unspecified
        }
        _ if matches!(get(b"crlf"), Some(Value::String(value)) if value == b"auto") => Text::Auto,
        _ => Text::Unspecified,
    };
    PathAttrs {
        text,
        crlf,
        eol: match get(b"eol") {
            Some(Value::String(value)) if value == b"lf" => Some(Eol::Lf),
            Some(Value::String(value)) if value == b"crlf" => Some(Eol::Crlf),
            _ => None,
        },
        filter: active(b"filter"),
        ident: active(b"ident"),
        encoding: active(b"working-tree-encoding"),
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::fs;

    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::crypto::Profile;
    use pqvcs_kernel::git::ObjectFormat;
    use pqvcs_kernel::hash::HashAlgorithm;
    use pqvcs_kernel::history::TreeEntry;

    use super::*;
    use crate::git::config::{AutoCrlf, RefStorage};
    use crate::ops::test_support::TestDir;

    pub(in crate::git) fn config(autocrlf: AutoCrlf, eol: Eol) -> GitConfig {
        GitConfig {
            autocrlf,
            eol,
            symlinks: true,
            ignorecase: false,
            name: None,
            email: None,
            excludes_file: None,
            attributes_file: None,
            object_format: ObjectFormat::Sha1,
            ref_storage: RefStorage::Files,
            sparse_checkout: false,
            worktree: None,
            bare: false,
        }
    }

    fn attr_entry(repo: &Repo, kind: EntryKind, bytes: &[u8]) -> TreeEntry {
        TreeEntry {
            name: b".gitattributes".to_vec(),
            kind,
            target: store_file(
                repo.store(),
                repo.config().hash,
                bytes,
                &ChunkerParams::default(),
            )
            .unwrap(),
        }
    }

    fn tree(repo: &Repo, entries: Vec<TreeEntry>) -> ObjectId {
        let tree = Tree::new(entries).unwrap();
        repo.store().put(&tree.encode().unwrap()).unwrap()
    }

    #[test]
    fn loads_tree_not_worktree_and_overrides_per_attribute() {
        let dir = TestDir::new();
        let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
        let nested = tree(
            &repo,
            vec![attr_entry(
                &repo,
                EntryKind::Executable,
                b"* binary !filter",
            )],
        );
        let root = tree(
            &repo,
            vec![
                attr_entry(&repo, EntryKind::File, b"* text=auto filter=lfs"),
                TreeEntry {
                    name: b"sub".to_vec(),
                    kind: EntryKind::Directory,
                    target: nested,
                },
            ],
        );
        fs::write(dir.0.join(".gitattributes"), b"* -text").unwrap();
        fs::write(dir.0.join("global"), b"* -text crlf=input eol=lf").unwrap();
        fs::create_dir_all(dir.0.join(".git/info")).unwrap();
        fs::write(
            dir.0.join(".git/info/attributes"),
            b"sub/keep !text eol=crlf",
        )
        .unwrap();
        let mut cfg = config(AutoCrlf::False, Eol::Native);
        cfg.attributes_file = Some("global".into());
        let attrs = Attributes::from_tree(&repo, &root, &cfg).unwrap();
        let other = attrs.for_path(b"other/sub/file").unwrap();
        assert!(matches!(other.text, Text::Auto) && other.filter);
        assert!(matches!(other.crlf, Some(CrlfAttr::Input)));
        let child = attrs.for_path(b"sub/file").unwrap();
        assert!(matches!(child.text, Text::Unset) && !child.filter);
        assert!(matches!(child.eol, Some(Eol::Lf)));
        let keep = attrs.for_path(b"sub/keep").unwrap();
        assert!(matches!(keep.text, Text::Unspecified) && !keep.filter);
        assert!(matches!(keep.eol, Some(Eol::Crlf)));
    }

    #[test]
    fn patterns_match_entries_not_ancestors() {
        let mut attrs = Attributes::new(true);
        attrs.add_file(
            b"",
            b"\xef\xbb\xbf*.TXT text\r\ndir/ filter=lfs\n/dir ident\n!other text",
        );
        attrs.add_file(
            b"dir",
            b"/a?/[ab] working-tree-encoding=UTF-16\n**/q crlf=input",
        );
        assert!(attrs.for_path(b"DIR").unwrap().ident);
        let child = attrs.for_path(b"dir/sub/file.txt").unwrap();
        assert!(matches!(child.text, Text::Set) && !child.ident && !child.filter);
        assert!(attrs.for_path(b"dir/a1/b").unwrap().encoding);
        assert!(!attrs.for_path(b"dir/x/a1/b").unwrap().encoding);
        assert!(matches!(
            attrs.for_path(b"dir/x/q").unwrap().crlf,
            Some(CrlfAttr::Input)
        ));
        assert!(matches!(
            attrs.for_path(b"other").unwrap().text,
            Text::Unspecified
        ));
    }

    #[test]
    fn quoted_byte_patterns_and_invalid_attribute_names() {
        let mut attrs = Attributes::new(false);
        attrs.add_file(
            b"",
            br##"
            # comment
            "#space \377\n " text
            \!literal ident
            bad text invalid/name
        "##,
        );
        assert!(matches!(
            attrs.for_path(b"#space \xff\n ").unwrap().text,
            Text::Set
        ));
        assert!(attrs.for_path(b"!literal").unwrap().ident);
        assert!(matches!(
            attrs.for_path(b"bad").unwrap().text,
            Text::Unspecified
        ));
    }

    #[test]
    fn macros_expand_only_winning_sets_in_attribute_order() {
        let mut attrs = Attributes::new(false);
        attrs.add_file(
            b"",
            b"* pack\n[attr]pack nested text\n[attr]nested pack ident\n\
            override pack -text\ndisabled -pack\nreset !pack\nvalued pack=1",
        );
        attrs.add_file(b"dir", b"[attr]pack -text\nfile pack");
        for path in [b"dir/file".as_slice(), b"file"] {
            let result = attrs.for_path(path).unwrap();
            assert!(matches!(result.text, Text::Set) && result.ident);
        }
        assert!(matches!(
            attrs.for_path(b"override").unwrap().text,
            Text::Unset
        ));
        for path in [b"disabled".as_slice(), b"reset", b"valued"] {
            let result = attrs.for_path(path).unwrap();
            assert!(matches!(result.text, Text::Unspecified) && !result.ident);
        }
    }

    #[test]
    fn read_optional_rejects_oversized_and_non_regular_files() {
        let dir = TestDir::new();
        let path = dir.0.join("attributes");

        // Missing file returns empty.
        assert!(read_optional(&path, false).unwrap().is_empty());
        assert!(read_optional(&path, true).unwrap().is_empty());

        // Oversized file returns CliError::Io.
        fs::File::create(&path)
            .unwrap()
            .set_len(MAX_ATTRIBUTES_FILE_BYTES + 1)
            .unwrap();
        assert!(matches!(
            read_optional(&path, false),
            Err(CliError::Io { .. })
        ));
        assert!(matches!(
            read_optional(&path, true),
            Err(CliError::Io { .. })
        ));
        fs::remove_file(&path).unwrap();

        #[cfg(unix)]
        {
            use rustix::fs::{mkfifoat, Mode, CWD};
            use std::os::unix::fs::symlink;

            // FIFO returns CliError::Io without blocking.
            mkfifoat(CWD, &path, Mode::RUSR | Mode::WUSR).unwrap();
            assert!(matches!(
                read_optional(&path, false),
                Err(CliError::Io { .. })
            ));
            assert!(matches!(
                read_optional(&path, true),
                Err(CliError::Io { .. })
            ));
            fs::remove_file(&path).unwrap();

            // Symlink to /dev/null returns CliError::Io without blocking.
            symlink("/dev/null", &path).unwrap();
            assert!(matches!(
                read_optional(&path, false),
                Err(CliError::Io { .. })
            ));
            assert!(matches!(
                read_optional(&path, true),
                Err(CliError::Io { .. })
            ));
            fs::remove_file(&path).unwrap();

            // Symlink to regular file: refused when follow_symlinks=false, allowed when true.
            let target = dir.0.join("target-attrs");
            fs::write(&target, b"*.txt text\n").unwrap();
            symlink(&target, &path).unwrap();
            assert!(matches!(
                read_optional(&path, false),
                Err(CliError::Io { .. })
            ));
            assert_eq!(read_optional(&path, true).unwrap(), b"*.txt text\n");
        }
    }

    #[test]
    fn session_loader_reads_disk_attributes_once_and_caches_subtrees() {
        let dir = TestDir::new();
        let repo = Repo::init(&dir.0, HashAlgorithm::Sha384, Profile::Default).unwrap();
        fs::write(dir.0.join("global-attrs"), b"*.glob text\n").unwrap();
        fs::create_dir_all(dir.0.join(".git/info")).unwrap();
        fs::write(dir.0.join(".git/info/attributes"), b"*.info eol=crlf\n").unwrap();

        let mut cfg = config(AutoCrlf::False, Eol::Native);
        cfg.attributes_file = Some("global-attrs".into());

        let dir_count = 32_usize;
        let mut subdirs: Vec<TreeEntry> = (0..dir_count)
            .map(|i| {
                let file_blob = store_file(
                    repo.store(),
                    repo.config().hash,
                    format!("hello {i}\n").as_bytes(),
                    &ChunkerParams::default(),
                )
                .unwrap();
                let mut entries = vec![TreeEntry {
                    name: b"file.txt".to_vec(),
                    kind: EntryKind::File,
                    target: file_blob,
                }];
                if i == 0 {
                    entries.push(attr_entry(&repo, EntryKind::File, b"*.txt text\n"));
                }
                TreeEntry {
                    name: format!("d{i:02}").into_bytes(),
                    kind: EntryKind::Directory,
                    target: tree(&repo, entries),
                }
            })
            .collect();

        let mut roots = vec![tree(&repo, subdirs.clone())];
        for step in 1..5_usize {
            let updated_blob = store_file(
                repo.store(),
                repo.config().hash,
                format!("updated {step}\n").as_bytes(),
                &ChunkerParams::default(),
            )
            .unwrap();
            let mut entries = vec![TreeEntry {
                name: b"file.txt".to_vec(),
                kind: EntryKind::File,
                target: updated_blob,
            }];
            if step == 2 {
                entries.push(attr_entry(&repo, EntryKind::File, b"*.txt -text\n"));
            }
            subdirs[step].target = tree(&repo, entries);
            roots.push(tree(&repo, subdirs.clone()));
        }

        let mut loader = AttributesLoader::new(&repo, &cfg);
        let _ = take_disk_attribute_reads();
        let _ = take_ord_attr_tree_decodes();

        for root in &roots {
            let attrs = loader.load(&repo, root).unwrap();
            assert!(matches!(attrs.for_path(b"x.glob").unwrap().text, Text::Set));
            assert!(matches!(
                attrs.for_path(b"x.info").unwrap().eol,
                Some(Eol::Crlf)
            ));
            assert!(matches!(
                attrs.for_path(b"d00/file.txt").unwrap().text,
                Text::Set
            ));
        }
        // Re-loading an already resolved root hits the resolved cache with 0 work.
        let cached = loader.load(&repo, &roots[2]).unwrap();
        assert!(matches!(
            cached.for_path(b"d02/file.txt").unwrap().text,
            Text::Unset
        ));

        // Disk attributes (global + .git/info/attributes) were read exactly once.
        assert_eq!(take_disk_attribute_reads(), 2);
        // First root decodes 1 + 32 = 33 trees; each of the 4 subsequent roots
        // decodes only the new root + 1 changed directory (2 trees each) = 41 total.
        assert_eq!(take_ord_attr_tree_decodes(), (1 + dir_count) + 4 * 2);

        // Cached validate_tree_budget still enforces MAX_DEPTH on a deep prefix with 0 decodes.
        let mut deep = tree(&repo, vec![]);
        for _ in 0..200 {
            deep = tree(
                &repo,
                vec![TreeEntry {
                    name: b"d".to_vec(),
                    kind: EntryKind::Directory,
                    target: deep,
                }],
            );
        }
        loader
            .validate_tree_budget(repo.store(), &deep, b"")
            .unwrap();
        let _ = take_ord_attr_tree_decodes();
        let deep_prefix = vec!["p"; 60].join("/");
        assert!(matches!(
            loader.validate_tree_budget(repo.store(), &deep, deep_prefix.as_bytes()),
            Err(CliError::Kernel(KernelError::Decode(
                pqvcs_kernel::DecodeError::InvalidValue {
                    field: "working-copy tree depth limit",
                }
            )))
        ));
        assert_eq!(take_ord_attr_tree_decodes(), 0);
    }
}
