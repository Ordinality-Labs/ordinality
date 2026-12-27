//! Read-only Git probes for the candidate inventory.
//!
//! Every call here is a Git command that only reads: `for-each-ref`,
//! `rev-parse`, `cat-file --batch-check`, `cat-file --batch`, `merge-base`,
//! and `rev-list`.
//! The Git configuration is read with `read_uncached`, which unlike
//! `config::read` writes no cache file under `.ord`.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsStr;

use pqvcs_kernel::git::{parse_commit_body, GitId, GitObjectType, ObjectFormat};

use super::types::{Probe, State};
use crate::display::escape;
use crate::error::CliError;
use crate::git::binary::Git;
use crate::git::config::{self, GitConfig};
use crate::git::objects::{parse_tree, CatFile, CatFileCheck};
use crate::git::{colocate, import};
use crate::repo::Repo;

/// Tree entry modes `git/import.rs` accepts.
const IMPORTABLE_MODES: [u64; 6] = [
    0o040_000, 0o100_644, 0o100_664, 0o100_755, 0o120_000, 0o160_000,
];

/// Maximum annotated-tag hops followed when peeling a tag object to a commit.
const MAX_TAG_PEEL_DEPTH: usize = 16;

/// Maximum commits visited during an in-process merge-base walk before falling
/// back to `git merge-base`.
const MAX_MERGE_BASE_VISITS: usize = 256;

/// Maximum commits walked between `commit` and `base` in-process before falling
/// back to `git rev-list --objects`.
const MAX_NEW_OBJECT_COMMITS: usize = 64;

/// Maximum tree/blob objects inspected during an in-process `new_objects` walk
/// before falling back to `git rev-list --objects`.
const MAX_NEW_OBJECTS: usize = 512;

/// The Git side of a colocated repository, ready to answer probes.
#[derive(Debug)]
pub(crate) struct GitCtx {
    pub(super) git: Git,
    pub(super) config: GitConfig,
    pub(super) format: ObjectFormat,
    head: Option<String>,
    shallow: HashSet<GitId>,
    merge_bases: RefCell<HashMap<(String, String), Option<String>>>,
    check: RefCell<Option<CatFileCheck>>,
    cat: RefCell<Option<CatFile>>,
}

enum PeelResult {
    Commit(GitId),
    Missing,
    NotCommit,
}

/// Whether Git can be asked at all.
#[derive(Debug)]
pub(crate) enum GitAccess {
    /// The repository has no colocated Git, so there are no Git candidates.
    NotColocated,
    /// Colocated, but Git cannot be used now; the text says why.
    Unavailable(String),
    /// Git answers.
    Ready(Box<GitCtx>),
}

/// How an explicit argument resolved against Git.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Resolved {
    /// A commit-ish that names this object id.
    Oid(String),
    /// A full object id of the other hash format.
    FormatMismatch(String),
    /// Git does not know the name.
    NotFound,
    /// Git failed; the text says how.
    Failed(String),
}

pub(super) fn run(git: &Git, args: &[&str]) -> Result<Vec<u8>, CliError> {
    let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
    git.run(&args, b"")
}

pub(super) fn exit_status(error: &CliError) -> Option<i32> {
    match error {
        CliError::Git { status, .. } => *status,
        _ => None,
    }
}

pub(super) fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim().to_owned()
}

fn short(id: &str) -> &str {
    id.get(..12).unwrap_or(id)
}

fn hex_len(format: ObjectFormat) -> usize {
    format.digest_len().saturating_mul(2)
}

fn format_name(format: ObjectFormat) -> &'static str {
    match format {
        ObjectFormat::Sha1 => "sha1",
        ObjectFormat::Sha256 => "sha256",
    }
}

fn is_full_hex(spec: &str) -> bool {
    matches!(spec.len(), 40 | 64) && spec.bytes().all(|b| b.is_ascii_hexdigit())
}

impl GitAccess {
    /// Opens the Git side without writing anything.
    pub(crate) fn open(repo: &Repo) -> Self {
        match colocate::read_config(repo) {
            Ok(None) => Self::NotColocated,
            Err(error) => Self::Unavailable(error.to_string()),
            Ok(Some(_)) => match GitCtx::open(repo) {
                Ok(ctx) => Self::Ready(Box::new(ctx)),
                Err(reason) => Self::Unavailable(reason),
            },
        }
    }
}

impl GitCtx {
    fn open(repo: &Repo) -> Result<Self, String> {
        let git = Git::find(repo.root()).map_err(|unavailable| unavailable.0.to_owned())?;
        let config = config::read_uncached(&git).map_err(|error| error.to_string())?;
        let format = config.object_format;
        let shallow = import::shallow_commits(&git, format).map_err(|error| error.to_string())?;
        let head = match run(&git, &["rev-parse", "--verify", "--quiet", "HEAD^{commit}"]) {
            Ok(out) => Some(text(&out)),
            Err(error) if exit_status(&error) == Some(1) => None,
            Err(error) => return Err(error.to_string()),
        };
        Ok(Self {
            git,
            config,
            format,
            head,
            shallow,
            merge_bases: RefCell::new(HashMap::new()),
            check: RefCell::new(None),
            cat: RefCell::new(None),
        })
    }

    pub(super) fn parse_git_id(&self, hex_id: &str) -> Option<GitId> {
        hex::decode(hex_id)
            .ok()
            .and_then(|bytes| GitId::new(self.format, &bytes).ok())
    }

    /// Queries an object's type using the lazy persistent `cat-file --batch-check`
    /// handle. Drops the handle on any I/O or protocol error so subsequent calls
    /// respawn cleanly.
    pub(super) fn check_object(&self, id: &GitId) -> Result<Option<GitObjectType>, CliError> {
        let mut slot = self.check.borrow_mut();
        if slot.is_none() {
            *slot = Some(CatFileCheck::start(&self.git)?);
        }
        let Some(checker) = slot.as_mut() else {
            return Err(CliError::GitData("cat-file check reader unavailable"));
        };
        let result = checker.check(id);
        if result.is_err() {
            *slot = None;
        }
        result
    }

    /// Runs `f` with the lazy persistent `cat-file --batch` handle. Drops the
    /// handle on any error so subsequent calls respawn cleanly.
    pub(super) fn with_cat_file<T>(
        &self,
        f: impl FnOnce(&mut CatFile) -> Result<T, CliError>,
    ) -> Result<T, CliError> {
        let mut slot = self.cat.borrow_mut();
        if slot.is_none() {
            *slot = Some(CatFile::start(&self.git)?);
        }
        let Some(reader) = slot.as_mut() else {
            return Err(CliError::GitData("cat-file reader unavailable"));
        };
        let result = f(reader);
        if result.is_err() {
            *slot = None;
        }
        result
    }

    /// Reads an object's type and body via the shared persistent `CatFile`.
    pub(super) fn read_object(
        &self,
        id: &GitId,
    ) -> Result<Option<(GitObjectType, Vec<u8>)>, CliError> {
        self.with_cat_file(|cat| cat.read(id))
    }

    /// Returns the merge base of two commits, using the per-command cache.
    pub(super) fn merge_base(&self, a: &str, b: &str) -> Result<Option<String>, CliError> {
        if a == b {
            return Ok(Some(a.to_owned()));
        }
        let key = if a <= b {
            (a.to_owned(), b.to_owned())
        } else {
            (b.to_owned(), a.to_owned())
        };
        if let Some(cached) = self.merge_bases.borrow().get(&key) {
            return Ok(cached.clone());
        }
        let computed = if let Some(resolved) = self.try_merge_base_in_process(a, b) {
            resolved
        } else {
            match run(&self.git, &["merge-base", a, b]) {
                Ok(out) => Some(text(&out)),
                Err(error) if exit_status(&error) == Some(1) => None,
                Err(error) => return Err(error),
            }
        };
        self.merge_bases.borrow_mut().insert(key, computed.clone());
        Ok(computed)
    }

    /// Resolves `merge_base(a, b)` in-process via `CatFile` and
    /// `parse_commit_body` for shallow-free bounded ancestor walks with a unique
    /// lowest common ancestor (or provably unrelated histories).
    ///
    /// Returns `None` to signal that the caller must fall back to
    /// `git merge-base`.
    fn try_merge_base_in_process(&self, a: &str, b: &str) -> Option<Option<String>> {
        if !self.shallow.is_empty() {
            return None;
        }
        let id_a = self.parse_git_id(a)?;
        let id_b = self.parse_git_id(b)?;

        let mut from_a = HashSet::new();
        let mut from_b = HashSet::new();
        let mut common = HashSet::new();
        let mut queue_a = VecDeque::new();
        let mut queue_b = VecDeque::new();

        from_a.insert(id_a.clone());
        queue_a.push_back(id_a);
        from_b.insert(id_b.clone());
        queue_b.push_back(id_b);

        let mut visits = 0usize;
        while !queue_a.is_empty() || !queue_b.is_empty() {
            if let Some(current) = queue_a.pop_front()
                && !common.contains(&current)
            {
                if visits >= MAX_MERGE_BASE_VISITS {
                    return None;
                }
                visits = visits.saturating_add(1);
                let Ok(Some((GitObjectType::Commit, body))) = self.read_object(&current) else {
                    return None;
                };
                let Ok(parsed) = parse_commit_body(self.format, &body) else {
                    return None;
                };
                for parent in parsed.parents {
                    if from_b.contains(&parent) {
                        common.insert(parent.clone());
                        from_a.insert(parent);
                    } else if from_a.insert(parent.clone()) {
                        queue_a.push_back(parent);
                    }
                }
            }
            if let Some(current) = queue_b.pop_front()
                && !common.contains(&current)
            {
                if visits >= MAX_MERGE_BASE_VISITS {
                    return None;
                }
                visits = visits.saturating_add(1);
                let Ok(Some((GitObjectType::Commit, body))) = self.read_object(&current) else {
                    return None;
                };
                let Ok(parsed) = parse_commit_body(self.format, &body) else {
                    return None;
                };
                for parent in parsed.parents {
                    if from_a.contains(&parent) {
                        common.insert(parent.clone());
                        from_b.insert(parent);
                    } else if from_b.insert(parent.clone()) {
                        queue_b.push_back(parent);
                    }
                }
            }
        }

        match common.len() {
            0 => Some(None),
            1 => {
                let lca = common.into_iter().next()?;
                Some(Some(hex::encode(lca.bytes())))
            }
            // Multiple common-ancestor frontiers (e.g. criss-cross merge): let
            // `git merge-base` perform its exact tie-breaking.
            _ => None,
        }
    }

    /// Peels `id` through any annotated tags to a commit using the shared batch
    /// handles.
    fn peel_to_commit(&self, id: &GitId) -> Result<PeelResult, CliError> {
        let mut current = id.clone();
        for _ in 0..MAX_TAG_PEEL_DEPTH {
            match self.check_object(&current)? {
                None => return Ok(PeelResult::Missing),
                Some(GitObjectType::Commit) => return Ok(PeelResult::Commit(current)),
                Some(GitObjectType::Tree | GitObjectType::Blob) => {
                    return Ok(PeelResult::NotCommit);
                }
                Some(GitObjectType::Tag) => {
                    let Some((GitObjectType::Tag, body)) = self.read_object(&current)? else {
                        return Ok(PeelResult::Missing);
                    };
                    let Some(next) = parse_tag_target(self.format, &body) else {
                        return Ok(PeelResult::NotCommit);
                    };
                    current = next;
                }
            }
        }
        Ok(PeelResult::NotCommit)
    }

    /// Reads the root tree ID of a Git commit (peeling annotated tags if needed)
    /// via the shared `CatFile` reader.
    pub(super) fn commit_tree(&self, id: &GitId) -> Result<GitId, CliError> {
        let commit_id = match self.peel_to_commit(id)? {
            PeelResult::Commit(commit_id) => commit_id,
            PeelResult::Missing => return Err(CliError::GitData("Git commit is missing")),
            PeelResult::NotCommit => return Err(CliError::GitData("Git object is not a commit")),
        };
        let Some((GitObjectType::Commit, body)) = self.read_object(&commit_id)? else {
            return Err(CliError::GitData("Git commit is missing"));
        };
        let parsed = parse_commit_body(self.format, &body)
            .map_err(|_| CliError::GitData("malformed Git commit"))?;
        Ok(parsed.tree)
    }

    /// Reads the raw body bytes of a Git commit via the shared `CatFile` reader.
    pub(super) fn read_commit_body(&self, hex_id: &str) -> Result<Vec<u8>, CliError> {
        let id = self
            .parse_git_id(hex_id)
            .ok_or(CliError::GitData("malformed Git object id"))?;
        let Some((GitObjectType::Commit, body)) = self.read_object(&id)? else {
            return Err(CliError::GitData("Git commit is missing or not a commit"));
        };
        Ok(body)
    }

    /// Local and remote-tracking branches as `(escaped ref name, object id)`.
    pub(crate) fn list_refs(&self) -> Result<Vec<(String, String)>, CliError> {
        let out = run(
            &self.git,
            &[
                "for-each-ref",
                "--format=%(objectname) %(refname)",
                "refs/heads",
                "refs/remotes",
            ],
        )?;
        let mut refs = Vec::new();
        for line in out.split(|&b| b == b'\n').filter(|line| !line.is_empty()) {
            let Some(space) = line.iter().position(|&b| b == b' ') else {
                continue;
            };
            let (oid, name) = line.split_at(space);
            let name = name.get(1..).unwrap_or_default();
            if name.ends_with(b"/HEAD") {
                continue;
            }
            refs.push((escape(name), text(oid)));
        }
        Ok(refs)
    }

    /// Resolves an explicit argument against Git.
    pub(crate) fn resolve(&self, spec: &str) -> Resolved {
        if is_full_hex(spec) && spec.len() != hex_len(self.format) {
            return Resolved::FormatMismatch(spec.to_ascii_lowercase());
        }
        if is_full_hex(spec) {
            return Resolved::Oid(spec.to_ascii_lowercase());
        }
        let peeled = format!("{spec}^{{commit}}");
        let args = [
            "rev-parse",
            "--verify",
            "--quiet",
            "--end-of-options",
            &peeled,
        ];
        match run(&self.git, &args) {
            Ok(out) => Resolved::Oid(text(&out)),
            Err(error) if exit_status(&error) == Some(1) => Resolved::NotFound,
            Err(error) => Resolved::Failed(error.to_string()),
        }
    }

    /// Probes one Git commit. `fetch` is the command that would supply it
    /// when its objects are missing.
    pub(crate) fn probe(&self, oid: &str, fetch: &str) -> Probe {
        let head = Some(oid.to_owned());
        if oid.len() != hex_len(self.format) {
            return Probe::refused(
                State::FormatMismatch,
                head,
                format!(
                    "object id has {} hex digits; this repository uses {} ({})",
                    oid.len(),
                    format_name(self.format),
                    hex_len(self.format)
                ),
                None,
            );
        }
        let unreadable = |error: &CliError| {
            Probe::refused(State::Unreadable, head.clone(), error.to_string(), None)
        };
        let Some(git_id) = self.parse_git_id(oid) else {
            return Probe::refused(
                State::MissingObjects,
                head,
                format!("commit {} is not in the local object store", short(oid)),
                Some(fetch.to_owned()),
            );
        };
        let commit = match self.peel_to_commit(&git_id) {
            Ok(PeelResult::Commit(commit_id)) => hex::encode(commit_id.bytes()),
            Ok(PeelResult::Missing) => {
                return Probe::refused(
                    State::MissingObjects,
                    head,
                    format!("commit {} is not in the local object store", short(oid)),
                    Some(fetch.to_owned()),
                );
            }
            Ok(PeelResult::NotCommit) => {
                return Probe::refused(
                    State::Unsupported,
                    head,
                    format!("object {} does not name a commit", short(oid)),
                    None,
                );
            }
            Err(error) => return unreadable(&error),
        };
        let base = match self.base_of(&commit) {
            Ok(base) => base,
            Err(error) => return unreadable(&error),
        };
        if let Some(probe) = self.shallow_refusal(&commit, base.as_deref()) {
            return probe;
        }
        let (missing, present) = match self.new_objects(&commit, base.as_deref()) {
            Ok(found) => found,
            Err(error) => return unreadable(&error),
        };
        if !missing.is_empty() {
            return Probe::refused(
                State::MissingObjects,
                Some(commit),
                format!(
                    "{} object(s) needed by this commit are missing, first {}",
                    missing.len(),
                    missing.first().map_or("", |id| short(id))
                ),
                Some(fetch.to_owned()),
            );
        }
        match self.refused_mode(&present) {
            Ok(None) => {}
            Ok(Some(reason)) => {
                return Probe::refused(State::Unsupported, Some(commit), reason, None);
            }
            Err(error) => return unreadable(&error),
        }
        Probe::available(commit, base)
    }

    /// The merge base with Git's `HEAD`, or the first parent when `HEAD` is
    /// unborn. `None` for a root commit or unrelated history.
    fn base_of(&self, commit: &str) -> Result<Option<String>, CliError> {
        match &self.head {
            Some(head) => self.merge_base(head, commit),
            None => {
                let Some(id) = self.parse_git_id(commit) else {
                    return Ok(None);
                };
                let Some((GitObjectType::Commit, body)) = self.read_object(&id)? else {
                    return Ok(None);
                };
                let parsed = parse_commit_body(self.format, &body)
                    .map_err(|_| CliError::GitData("malformed Git commit"))?;
                Ok(parsed
                    .parents
                    .first()
                    .map(|parent| hex::encode(parent.bytes())))
            }
        }
    }

    fn in_shallow(&self, id: &str) -> bool {
        self.parse_git_id(id)
            .is_some_and(|id| self.shallow.contains(&id))
    }

    /// In a shallow clone a base that is missing or sits on the boundary is
    /// not a trustworthy base: the real one may lie in the cut history.
    fn shallow_refusal(&self, commit: &str, base: Option<&str>) -> Option<Probe> {
        if self.shallow.is_empty() {
            return None;
        }
        let cut = match base {
            None => Some("no common base with HEAD in the shallow history".to_owned()),
            Some(base) if self.in_shallow(base) => {
                Some(format!("base {} is a shallow boundary commit", short(base)))
            }
            Some(_) if self.in_shallow(commit) => Some(format!(
                "commit {} is a shallow boundary commit",
                short(commit)
            )),
            Some(_) => None,
        }?;
        Some(Probe::refused(
            State::Shallow,
            Some(commit.to_owned()),
            cut,
            Some("git fetch --unshallow".to_owned()),
        ))
    }

    /// The objects the commit adds over its base, as `(missing, present)`.
    fn new_objects(
        &self,
        commit: &str,
        base: Option<&str>,
    ) -> Result<(Vec<String>, Vec<String>), CliError> {
        if base == Some(commit) {
            return Ok((Vec::new(), Vec::new()));
        }
        if let Some(base_hex) = base
            && let Some(found) = self.try_new_objects_in_process(commit, base_hex)
        {
            return Ok(found);
        }
        let exclude = base.map(|base| format!("^{base}"));
        let mut args = vec![
            "rev-list",
            "--objects",
            "--missing=print",
            "--no-object-names",
        ];
        args.push(commit);
        if let Some(exclude) = &exclude {
            args.push(exclude);
        }
        let out = run(&self.git, &args)?;
        let mut missing = Vec::new();
        let mut present = Vec::new();
        for line in out.split(|&b| b == b'\n').filter(|line| !line.is_empty()) {
            match line.strip_prefix(b"?") {
                Some(id) => missing.push(text(id)),
                None => present.push(text(line)),
            }
        }
        Ok((missing, present))
    }

    /// Walks commits and trees in `base..commit` in-process via `CatFile` and
    /// `parse_tree` for bounded ranges with a known base.
    ///
    /// Returns `None` to signal that the caller must fall back to
    /// `git rev-list --objects`.
    fn try_new_objects_in_process(
        &self,
        commit: &str,
        base: &str,
    ) -> Option<(Vec<String>, Vec<String>)> {
        if !self.shallow.is_empty() {
            return None;
        }
        let commit_id = self.parse_git_id(commit)?;
        let base_id = self.parse_git_id(base)?;

        // 1. Collect all commits in `base..commit`, requiring every parent chain
        //    to terminate at `base_id` within `MAX_NEW_OBJECT_COMMITS`.
        let mut commit_queue = VecDeque::new();
        let mut seen_commits = HashSet::new();
        let mut new_commits: Vec<(GitId, GitId)> = Vec::new();
        commit_queue.push_back(commit_id.clone());
        seen_commits.insert(commit_id);

        while let Some(cid) = commit_queue.pop_front() {
            if cid == base_id {
                continue;
            }
            if new_commits.len() >= MAX_NEW_OBJECT_COMMITS {
                return None;
            }
            let Ok(Some((GitObjectType::Commit, body))) = self.read_object(&cid) else {
                return None;
            };
            let Ok(parsed) = parse_commit_body(self.format, &body) else {
                return None;
            };
            if parsed.parents.is_empty() {
                // Reached a root commit without hitting `base_id`; fall back to
                // `git rev-list` so ancestry exclusion is exact.
                return None;
            }
            new_commits.push((cid, parsed.tree));
            for parent in parsed.parents {
                if parent != base_id && seen_commits.insert(parent.clone()) {
                    commit_queue.push_back(parent);
                }
            }
        }

        // 2. Collect `base_id`'s root tree and reachable subtrees/blobs into
        //    `excluded` so unchanged objects are not re-walked.
        let Ok(Some((GitObjectType::Commit, base_body))) = self.read_object(&base_id) else {
            return None;
        };
        let Ok(base_parsed) = parse_commit_body(self.format, &base_body) else {
            return None;
        };
        let mut excluded = HashSet::new();
        let mut base_trees = vec![base_parsed.tree];
        while let Some(tree_id) = base_trees.pop() {
            if !excluded.insert(tree_id.clone()) {
                continue;
            }
            if excluded.len() > MAX_NEW_OBJECTS {
                return None;
            }
            let Ok(Some((GitObjectType::Tree, body))) = self.read_object(&tree_id) else {
                return None;
            };
            let Ok(entries) = parse_tree(self.format, &body) else {
                return None;
            };
            for entry in entries {
                if entry.mode == 0o160_000 {
                    continue;
                }
                if entry.mode == 0o040_000 {
                    base_trees.push(entry.id);
                } else {
                    excluded.insert(entry.id);
                    if excluded.len() > MAX_NEW_OBJECTS {
                        return None;
                    }
                }
            }
        }

        // 3. Walk all trees and non-gitlink entries of `new_commits`.
        let mut seen = HashSet::new();
        let mut missing = Vec::new();
        let mut present = Vec::new();
        let mut tree_stack = Vec::new();

        for (cid, root_tree) in new_commits {
            if seen.insert(cid.clone()) {
                present.push(hex::encode(cid.bytes()));
            }
            if !excluded.contains(&root_tree) && seen.insert(root_tree.clone()) {
                tree_stack.push(root_tree);
            }
        }

        while let Some(tree_id) = tree_stack.pop() {
            if seen.len() > MAX_NEW_OBJECTS {
                return None;
            }
            match self.read_object(&tree_id) {
                Ok(None) => {
                    missing.push(hex::encode(tree_id.bytes()));
                }
                Ok(Some((GitObjectType::Tree, body))) => {
                    present.push(hex::encode(tree_id.bytes()));
                    let Ok(entries) = parse_tree(self.format, &body) else {
                        // Malformed tree: keep it in `present` so `refused_mode`
                        // reports the exact malformed-tree refusal.
                        continue;
                    };
                    for entry in entries {
                        if entry.mode == 0o160_000 {
                            continue;
                        }
                        if excluded.contains(&entry.id) || !seen.insert(entry.id.clone()) {
                            continue;
                        }
                        if seen.len() > MAX_NEW_OBJECTS {
                            return None;
                        }
                        if entry.mode == 0o040_000 {
                            tree_stack.push(entry.id);
                        } else {
                            match self.check_object(&entry.id) {
                                Ok(Some(_)) => present.push(hex::encode(entry.id.bytes())),
                                Ok(None) => missing.push(hex::encode(entry.id.bytes())),
                                Err(_) => return None,
                            }
                        }
                    }
                }
                Ok(Some(_)) | Err(_) => return None,
            }
        }

        Some((missing, present))
    }

    /// The first new tree with an entry import refuses. Git's own diff
    /// output canonicalizes modes, so the raw tree bodies are read.
    fn refused_mode(&self, present: &[String]) -> Result<Option<String>, CliError> {
        for id in present {
            let Some(git_id) = self.parse_git_id(id) else {
                continue;
            };
            if self.check_object(&git_id)? != Some(GitObjectType::Tree) {
                continue;
            }
            let Some((_, body)) = self.read_object(&git_id)? else {
                continue;
            };
            let Ok(entries) = parse_tree(self.format, &body) else {
                return Ok(Some(format!(
                    "tree {} is malformed, which import refuses",
                    short(id)
                )));
            };
            if let Some(entry) = entries
                .iter()
                .find(|entry| !IMPORTABLE_MODES.contains(&entry.mode))
            {
                return Ok(Some(format!(
                    "tree {} entry {} has Git mode {:o}, which import refuses",
                    short(id),
                    escape(&entry.name),
                    entry.mode
                )));
            }
        }
        Ok(None)
    }
}

/// Extracts the target `GitId` from the `object <hex>\n` header of an annotated
/// tag body.
fn parse_tag_target(format: ObjectFormat, body: &[u8]) -> Option<GitId> {
    let first_line = body.split(|&b| b == b'\n').next()?;
    let hex_bytes = first_line.strip_prefix(b"object ")?;
    if hex_bytes.len() != hex_len(format) {
        return None;
    }
    let hex_str = std::str::from_utf8(hex_bytes).ok()?;
    let decoded = hex::decode(hex_str).ok()?;
    GitId::new(format, &decoded).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::objects::{tree_body, GitTreeEntry, LooseWriter};
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempGitRepo {
        dir: PathBuf,
    }

    impl TempGitRepo {
        fn new(label: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "pqvcs-git-probe-{label}-{}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            let status = std::process::Command::new("git")
                .args(["init", "--quiet", "--template=", "-b", "main"])
                .current_dir(&dir)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("HOME", &dir)
                .status()
                .expect("git init");
            assert!(status.success());
            Self { dir }
        }

        fn ctx(&self) -> GitCtx {
            let git = Git::find(&self.dir).unwrap();
            let config = config::read_uncached(&git).unwrap();
            GitCtx {
                format: config.object_format,
                git,
                config,
                head: None,
                shallow: HashSet::new(),
                merge_bases: RefCell::new(HashMap::new()),
                check: RefCell::new(None),
                cat: RefCell::new(None),
            }
        }

        fn writer(&self) -> LooseWriter {
            LooseWriter::new(self.dir.join(".git").join("objects"), ObjectFormat::Sha1)
        }
    }

    impl Drop for TempGitRepo {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn write_commit(writer: &LooseWriter, tree: &GitId, parents: &[&str], msg: &str) -> String {
        let mut body = format!("tree {}\n", hex::encode(tree.bytes()));
        for parent in parents {
            body.push_str(&format!("parent {parent}\n"));
        }
        body.push_str(
            "author Test <test@ord.invalid> 1700000000 +0000\n\
             committer Test <test@ord.invalid> 1700000000 +0000\n\n",
        );
        body.push_str(msg);
        body.push('\n');
        let id = writer
            .write(GitObjectType::Commit, body.as_bytes())
            .unwrap();
        hex::encode(id.bytes())
    }

    #[test]
    fn parse_tag_target_extracts_valid_sha1_and_sha256_targets() {
        let sha1_hex = "a".repeat(40);
        let tag_body = format!("object {sha1_hex}\ntype commit\ntag v1\n\nmsg\n");
        let parsed = parse_tag_target(ObjectFormat::Sha1, tag_body.as_bytes()).unwrap();
        assert_eq!(hex::encode(parsed.bytes()), sha1_hex);
        assert!(parse_tag_target(ObjectFormat::Sha256, tag_body.as_bytes()).is_none());

        let sha256_hex = "b".repeat(64);
        let tag_body_256 = format!("object {sha256_hex}\ntype commit\ntag v2\n\nmsg\n");
        let parsed_256 = parse_tag_target(ObjectFormat::Sha256, tag_body_256.as_bytes()).unwrap();
        assert_eq!(hex::encode(parsed_256.bytes()), sha256_hex);

        assert!(parse_tag_target(ObjectFormat::Sha1, b"tree aaaa\n").is_none());
        assert!(parse_tag_target(ObjectFormat::Sha1, b"object not-hex\n").is_none());
    }

    #[test]
    fn merge_base_in_process_matches_git_and_falls_back_on_criss_cross_and_missing() {
        let repo = TempGitRepo::new("merge-base");
        let writer = repo.writer();
        let blob_a = writer.write(GitObjectType::Blob, b"a\n").unwrap();
        let tree_a = writer
            .write(
                GitObjectType::Tree,
                &tree_body(&[GitTreeEntry {
                    mode: 0o100_644,
                    name: b"a.txt".to_vec(),
                    id: blob_a,
                }])
                .unwrap(),
            )
            .unwrap();

        let root = write_commit(&writer, &tree_a, &[], "root");
        let base = write_commit(&writer, &tree_a, &[&root], "base");
        let left = write_commit(&writer, &tree_a, &[&base], "left");
        let right = write_commit(&writer, &tree_a, &[&base], "right");
        let unrelated = write_commit(&writer, &tree_a, &[], "unrelated");
        // Criss-cross merges: both `left` and `right` are maximal common ancestors.
        let cc1 = write_commit(&writer, &tree_a, &[&left, &right], "cc1");
        let cc2 = write_commit(&writer, &tree_a, &[&right, &left], "cc2");
        // Commit with a missing parent triggers fallback.
        let ghost_parent = "c".repeat(40);
        let broken = write_commit(&writer, &tree_a, &[&ghost_parent], "broken");
        writer.flush().unwrap();

        let ctx = repo.ctx();
        assert_eq!(
            ctx.try_merge_base_in_process(&base, &left),
            Some(Some(base.clone()))
        );
        assert_eq!(
            ctx.try_merge_base_in_process(&left, &right),
            Some(Some(base.clone()))
        );
        assert_eq!(ctx.try_merge_base_in_process(&left, &unrelated), Some(None));
        assert_eq!(ctx.try_merge_base_in_process(&cc1, &cc2), None);
        assert_eq!(ctx.try_merge_base_in_process(&broken, &base), None);

        // Verify parity with `git merge-base` for all valid pairs including criss-cross fallback.
        for (a, b) in [
            (&base, &left),
            (&left, &right),
            (&left, &unrelated),
            (&cc1, &cc2),
        ] {
            let expected = match run(&ctx.git, &["merge-base", a, b]) {
                Ok(out) => Some(text(&out)),
                Err(error) if exit_status(&error) == Some(1) => None,
                Err(error) => panic!("git merge-base failed: {error}"),
            };
            assert_eq!(ctx.merge_base(a, b).unwrap(), expected);
        }
    }

    #[test]
    fn new_objects_in_process_matches_git_rev_list_and_handles_missing_and_fallback() {
        let repo = TempGitRepo::new("new-objects");
        let writer = repo.writer();
        let blob_base = writer.write(GitObjectType::Blob, b"base\n").unwrap();
        let tree_base = writer
            .write(
                GitObjectType::Tree,
                &tree_body(&[GitTreeEntry {
                    mode: 0o100_644,
                    name: b"a.txt".to_vec(),
                    id: blob_base.clone(),
                }])
                .unwrap(),
            )
            .unwrap();
        let base = write_commit(&writer, &tree_base, &[], "base");

        let blob_new = writer.write(GitObjectType::Blob, b"new\n").unwrap();
        let sub_tree = writer
            .write(
                GitObjectType::Tree,
                &tree_body(&[GitTreeEntry {
                    mode: 0o100_644,
                    name: b"sub.txt".to_vec(),
                    id: blob_new,
                }])
                .unwrap(),
            )
            .unwrap();
        let tree_tip = writer
            .write(
                GitObjectType::Tree,
                &tree_body(&[
                    GitTreeEntry {
                        mode: 0o100_644,
                        name: b"a.txt".to_vec(),
                        id: blob_base,
                    },
                    GitTreeEntry {
                        mode: 0o040_000,
                        name: b"dir".to_vec(),
                        id: sub_tree,
                    },
                ])
                .unwrap(),
            )
            .unwrap();
        let tip = write_commit(&writer, &tree_tip, &[&base], "tip");

        // Commit referencing a missing blob in its tree.
        let missing_blob_id = GitId::new(ObjectFormat::Sha1, &[0xde; 20]).unwrap();
        let tree_missing = writer
            .write(
                GitObjectType::Tree,
                &tree_body(&[GitTreeEntry {
                    mode: 0o100_644,
                    name: b"gone.txt".to_vec(),
                    id: missing_blob_id.clone(),
                }])
                .unwrap(),
            )
            .unwrap();
        let tip_missing = write_commit(&writer, &tree_missing, &[&base], "missing");
        writer.flush().unwrap();

        let ctx = repo.ctx();

        // Bounded loose walk matches `git rev-list --objects --no-object-names tip ^base`.
        let (in_proc_missing, in_proc_present) =
            ctx.try_new_objects_in_process(&tip, &base).unwrap();
        assert!(in_proc_missing.is_empty());
        let exclude = format!("^{base}");
        let git_out = run(
            &ctx.git,
            &["rev-list", "--objects", "--no-object-names", &tip, &exclude],
        )
        .unwrap();
        let expected_present: BTreeSet<String> = git_out
            .split(|&b| b == b'\n')
            .filter(|l| !l.is_empty())
            .map(text)
            .collect();
        let actual_present: BTreeSet<String> = in_proc_present.into_iter().collect();
        assert_eq!(actual_present, expected_present);

        // Missing blob is reported in `missing`.
        let (missing, _present) = ctx.try_new_objects_in_process(&tip_missing, &base).unwrap();
        assert_eq!(missing, vec![hex::encode(missing_blob_id.bytes())]);

        // `base == None` falls back to `git rev-list --objects` cleanly.
        let (none_missing, none_present) = ctx.new_objects(&tip, None).unwrap();
        assert!(none_missing.is_empty());
        let git_all = run(
            &ctx.git,
            &["rev-list", "--objects", "--no-object-names", &tip],
        )
        .unwrap();
        let expected_all: BTreeSet<String> = git_all
            .split(|&b| b == b'\n')
            .filter(|l| !l.is_empty())
            .map(text)
            .collect();
        let actual_all: BTreeSet<String> = none_present.into_iter().collect();
        assert_eq!(actual_all, expected_all);
    }
}
