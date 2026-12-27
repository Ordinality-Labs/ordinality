//! Rehearse read-only Git probe, tree conversion, and PR/remote implementations
//! for [`pqvcs_cli_bridge_api::BridgeProvider`].

use std::cell::RefCell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsStr;

use pqvcs_cli_bridge_api::{
    RehearseConvertedTree, RehearseGitAccess, RehearseGitCtx, RehearseGitProbe,
    RehearseGitResolved, RehearseGitState, RehearseGitTreeConverter,
};
use pqvcs_cli_core::display::escape;
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_kernel::git::{parse_commit_body, GitId, GitObjectType, ObjectFormat};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::ObjectStore;

use crate::git::binary::Git;
use crate::git::config::{self, GitConfig};
use crate::git::import::{self, convert_git_tree, Converted, OverlayTreeCaches};
use crate::git::objects::{parse_tree, CatFile, CatFileCheck};
use crate::git::{colocate, remotes};

const IMPORTABLE_MODES: [u64; 6] = [
    0o040_000, 0o100_644, 0o100_664, 0o100_755, 0o120_000, 0o160_000,
];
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

fn run(git: &Git, args: &[&str]) -> Result<Vec<u8>, CliError> {
    let args: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
    git.run(&args, b"")
}

fn exit_status(error: &CliError) -> Option<i32> {
    match error {
        CliError::Git { status, .. } => *status,
        _ => None,
    }
}

fn text(bytes: &[u8]) -> String {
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

fn probe_refused(
    state: RehearseGitState,
    head: Option<String>,
    reason: String,
    hint: Option<String>,
) -> RehearseGitProbe {
    RehearseGitProbe {
        state,
        head,
        base: None,
        reason: Some(reason),
        hint,
    }
}

enum PeelResult {
    Commit(GitId),
    Missing,
    NotCommit,
}

#[derive(Debug)]
struct GitProbeCtx {
    git: Git,
    config: GitConfig,
    format: ObjectFormat,
    head: Option<String>,
    shallow: HashSet<GitId>,
    merge_bases: RefCell<HashMap<(String, String), Option<String>>>,
    check: RefCell<Option<CatFileCheck>>,
    cat: RefCell<Option<CatFile>>,
}

impl GitProbeCtx {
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

    fn parse_git_id(&self, hex_id: &str) -> Option<GitId> {
        hex::decode(hex_id)
            .ok()
            .and_then(|bytes| GitId::new(self.format, &bytes).ok())
    }

    fn check_object(&self, id: &GitId) -> Result<Option<GitObjectType>, CliError> {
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

    fn with_cat_file<T>(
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

    fn read_object(&self, id: &GitId) -> Result<Option<(GitObjectType, Vec<u8>)>, CliError> {
        self.with_cat_file(|cat| cat.read(id))
    }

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

    fn commit_tree(&self, id: &GitId) -> Result<GitId, CliError> {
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

    fn shallow_refusal(&self, commit: &str, base: Option<&str>) -> Option<RehearseGitProbe> {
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
        Some(probe_refused(
            RehearseGitState::Shallow,
            Some(commit.to_owned()),
            cut,
            Some("git fetch --unshallow".to_owned()),
        ))
    }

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
            _ => None,
        }
    }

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
                return None;
            }
            new_commits.push((cid, parsed.tree));
            for parent in parsed.parents {
                if parent != base_id && seen_commits.insert(parent.clone()) {
                    commit_queue.push_back(parent);
                }
            }
        }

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

struct GitTreeConverter<'a> {
    ctx: &'a GitProbeCtx,
    repo: &'a Repo,
    out: &'a dyn ObjectStore,
    base_commit: String,
    base_converted: Converted,
    caches: OverlayTreeCaches,
}

impl std::fmt::Debug for GitTreeConverter<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitTreeConverter")
            .field("base_commit", &self.base_commit)
            .finish()
    }
}

impl RehearseGitTreeConverter for GitTreeConverter<'_> {
    fn base_tree(&self) -> &ObjectId {
        &self.base_converted.tree
    }

    fn convert_commit(&mut self, commit_hex: &str) -> Result<RehearseConvertedTree, CliError> {
        let commit = self
            .ctx
            .parse_git_id(commit_hex)
            .ok_or(CliError::GitData("malformed Git object id"))?;
        let tree = self.ctx.commit_tree(&commit)?;
        let converted = self.ctx.with_cat_file(|reader| {
            convert_git_tree(
                self.out,
                self.repo,
                &self.ctx.git,
                &self.ctx.config,
                reader,
                &tree,
                Some(&self.base_converted),
                &commit,
                &mut self.caches,
            )
        })?;
        let merge_base_tree = match self.ctx.merge_base(&self.base_commit, commit_hex)? {
            Some(id) if id == self.base_commit => Some(self.base_converted.tree.clone()),
            Some(id) => {
                let mb_commit = self
                    .ctx
                    .parse_git_id(&id)
                    .ok_or(CliError::GitData("malformed Git object id"))?;
                let mb_tree = self.ctx.commit_tree(&mb_commit)?;
                let mb_converted = self.ctx.with_cat_file(|reader| {
                    convert_git_tree(
                        self.out,
                        self.repo,
                        &self.ctx.git,
                        &self.ctx.config,
                        reader,
                        &mb_tree,
                        Some(&self.base_converted),
                        &mb_commit,
                        &mut self.caches,
                    )
                })?;
                Some(mb_converted.tree)
            }
            None => None,
        };
        Ok(RehearseConvertedTree {
            merge_base_tree,
            candidate_tree: converted.tree,
        })
    }
}

impl RehearseGitCtx for GitProbeCtx {
    fn format(&self) -> ObjectFormat {
        self.format
    }

    fn head(&self) -> Option<&str> {
        self.head.as_deref()
    }

    fn list_refs(&self) -> Result<Vec<(String, String)>, CliError> {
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

    fn resolve(&self, spec: &str) -> RehearseGitResolved {
        if is_full_hex(spec) && spec.len() != hex_len(self.format) {
            return RehearseGitResolved::FormatMismatch(spec.to_ascii_lowercase());
        }
        if is_full_hex(spec) {
            return RehearseGitResolved::Oid(spec.to_ascii_lowercase());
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
            Ok(out) => RehearseGitResolved::Oid(text(&out)),
            Err(error) if exit_status(&error) == Some(1) => RehearseGitResolved::NotFound,
            Err(error) => RehearseGitResolved::Failed(error.to_string()),
        }
    }

    fn probe(&self, oid: &str, fetch: &str) -> RehearseGitProbe {
        let head = Some(oid.to_owned());
        if oid.len() != hex_len(self.format) {
            return probe_refused(
                RehearseGitState::FormatMismatch,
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
            probe_refused(
                RehearseGitState::Unreadable,
                head.clone(),
                error.to_string(),
                None,
            )
        };
        let Some(git_id) = self.parse_git_id(oid) else {
            return probe_refused(
                RehearseGitState::MissingObjects,
                head,
                format!("commit {} is not in the local object store", short(oid)),
                Some(fetch.to_owned()),
            );
        };
        let commit = match self.peel_to_commit(&git_id) {
            Ok(PeelResult::Commit(commit_id)) => hex::encode(commit_id.bytes()),
            Ok(PeelResult::Missing) => {
                return probe_refused(
                    RehearseGitState::MissingObjects,
                    head,
                    format!("commit {} is not in the local object store", short(oid)),
                    Some(fetch.to_owned()),
                );
            }
            Ok(PeelResult::NotCommit) => {
                return probe_refused(
                    RehearseGitState::Unsupported,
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
            return probe_refused(
                RehearseGitState::MissingObjects,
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
                return probe_refused(RehearseGitState::Unsupported, Some(commit), reason, None);
            }
            Err(error) => return unreadable(&error),
        }
        RehearseGitProbe {
            state: RehearseGitState::Available,
            head: Some(commit),
            base,
            reason: None,
            hint: None,
        }
    }

    fn merge_base(&self, a: &str, b: &str) -> Result<Option<String>, CliError> {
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

    fn read_commit_body(&self, hex_id: &str) -> Result<Vec<u8>, CliError> {
        let id = self
            .parse_git_id(hex_id)
            .ok_or(CliError::GitData("malformed Git object id"))?;
        let Some((GitObjectType::Commit, body)) = self.read_object(&id)? else {
            return Err(CliError::GitData("Git commit is missing or not a commit"));
        };
        Ok(body)
    }

    fn open_tree_converter<'a>(
        &'a self,
        repo: &'a Repo,
        out: &'a dyn ObjectStore,
        base_head: &str,
    ) -> Result<Box<dyn RehearseGitTreeConverter + 'a>, CliError> {
        let commit = self
            .parse_git_id(base_head)
            .ok_or(CliError::GitData("malformed Git object id"))?;
        let tree = self.commit_tree(&commit)?;
        let mut caches = OverlayTreeCaches::new(out, repo, &self.config)?;
        let base_converted = self.with_cat_file(|reader| {
            convert_git_tree(
                out,
                repo,
                &self.git,
                &self.config,
                reader,
                &tree,
                None,
                &commit,
                &mut caches,
            )
        })?;
        Ok(Box::new(GitTreeConverter {
            ctx: self,
            repo,
            out,
            base_commit: base_head.to_owned(),
            base_converted,
            caches,
        }))
    }
}

pub(super) fn open_rehearse_git(repo: &Repo) -> RehearseGitAccess {
    match colocate::read_config(repo) {
        Ok(None) => RehearseGitAccess::NotColocated,
        Err(error) => RehearseGitAccess::Unavailable(error.to_string()),
        Ok(Some(_)) => match GitProbeCtx::open(repo) {
            Ok(ctx) => RehearseGitAccess::Ready(Box::new(ctx)),
            Err(reason) => RehearseGitAccess::Unavailable(reason),
        },
    }
}

fn find_git(repo: &Repo) -> Result<Git, CliError> {
    Git::find(repo.root()).map_err(|reason| CliError::Git {
        command: "git".to_owned(),
        status: None,
        stderr: reason.0.to_owned(),
    })
}

pub(super) fn resolve_push_remote(repo: &Repo, explicit: Option<&str>) -> Result<String, CliError> {
    let git = find_git(repo)?;
    let branch = remotes::current_attached_branch(&git);
    remotes::resolve_push_remote(&git, explicit, branch.as_deref())
}

pub(super) fn current_attached_branch(repo: &Repo) -> Result<Option<String>, CliError> {
    let git = find_git(repo)?;
    Ok(remotes::current_attached_branch(&git))
}

pub(super) fn resolve_remote_trunk(repo: &Repo, remote: &str) -> Result<Option<String>, CliError> {
    let git = find_git(repo)?;
    Ok(remotes::resolve_remote_trunk(&git, remote))
}

pub(super) fn git_remote_url(repo: &Repo, remote: &str) -> Result<String, CliError> {
    let git = find_git(repo)?;
    let out = git
        .run(
            &[
                OsStr::new("remote"),
                OsStr::new("get-url"),
                OsStr::new(remote),
            ],
            b"",
        )
        .map_err(|e| CliError::Forge(format!("failed to read URL for remote '{remote}': {e}")))?;
    Ok(String::from_utf8_lossy(&out).trim().to_owned())
}

pub(super) fn git_rev_parse_branch_head(
    repo: &Repo,
    branch: &str,
) -> Result<Option<String>, CliError> {
    let git = find_git(repo)?;
    let full_ref = format!("refs/heads/{branch}");
    let out = git
        .run(
            &[
                OsStr::new("rev-parse"),
                OsStr::new("--verify"),
                OsStr::new("--quiet"),
                OsStr::new(&full_ref),
            ],
            b"",
        )
        .ok();
    Ok(out.and_then(|bytes| {
        let s = String::from_utf8_lossy(&bytes).trim().to_owned();
        (!s.is_empty()).then_some(s)
    }))
}

pub(super) fn collect_stack_branches(
    repo: &Repo,
    idx: &OpIndex,
    remote: &str,
    include_trunk: bool,
) -> Result<Vec<String>, CliError> {
    let git = find_git(repo)?;
    remotes::collect_stack_branches(repo, idx, &git, remote, include_trunk)
}

pub(super) fn git_push_branches(
    repo_root: &std::path::Path,
    remote: &str,
    branches: &[String],
) -> Result<(), CliError> {
    let git = Git::find(repo_root).map_err(|reason| CliError::Git {
        command: "git".to_owned(),
        status: None,
        stderr: reason.0.to_owned(),
    })?;
    let mut git_args: Vec<&OsStr> = vec![OsStr::new("push"), OsStr::new("--force-with-lease")];
    git_args.push(OsStr::new(remote));
    for branch in branches {
        git_args.push(OsStr::new(branch.as_str()));
    }
    let _ = git.run(&git_args, b"")?;
    Ok(())
}

#[cfg(test)]
#[path = "rehearse_impl_tests.rs"]
mod tests;
