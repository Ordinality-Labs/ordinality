//! Shared read-only parsing and drift-verification helpers for saved
//! `pqvcs/rehearsal/v1` JSON files (`--from-rehearsal <PATH>`).
//!
//! Used by both `ord rehearse package --from-rehearsal` and
//! `ord merge --from-rehearsal <PATH> --wave <N>`. Strictly read-only: never
//! acquires a write lock or mutates any repository state.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::GitId;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::candidate_tree::Loader;
use super::git_probe::{GitAccess, GitCtx, Resolved};
use super::inventory::render_id;
use super::pairs_types::{BasePin, CandidateState, Rehearsal};
use super::saved_parse::parse_rehearsal_json;
use super::types::Source;
use super::waves::candidate_label;
use crate::display::escape;
use crate::error::CliError;
use crate::git::mapping;
use crate::helpers::load_view;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::wc::overlay::ScanOverlayStore;

/// Maximum size of a `--from-rehearsal` JSON file we will read (64 MiB).
pub(crate) const MAX_REHEARSAL_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Result of reading and parsing a saved `pqvcs/rehearsal/v1` file.
pub(crate) struct LoadedRehearsal {
    /// Parsed rehearsal data.
    pub rehearsal: Rehearsal,
    /// Stage recorded in the file (`"pairs"` or `"plan"`).
    pub stage: String,
    /// SHA-384 digest of the raw file bytes (`sha384:<hex>`).
    pub sha384: String,
}

/// A drift-verified wave extracted from a saved `pqvcs/rehearsal/v1`
/// (`stage: "plan"`) file, ready for landing via `ord merge --from-rehearsal`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRehearsalWave {
    /// 1-indexed wave number.
    pub wave: usize,
    /// Resolved base head revision in the local Ord object store.
    pub base_rev: ObjectId,
    /// Verified base tree digest.
    pub base_tree: ObjectId,
    /// Resolved wave member head revisions in the local Ord object store, in wave order.
    pub member_revs: Vec<ObjectId>,
    /// Pinned verified aggregate tree digest for this wave.
    pub expected_tree: ObjectId,
}

/// Reads and strictly parses a saved `--from-rehearsal <PATH>` JSON file,
/// enforcing [`MAX_REHEARSAL_FILE_BYTES`].
pub(crate) fn read_rehearsal_file(path: &Path) -> Result<LoadedRehearsal, CliError> {
    let meta = fs::metadata(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if meta.len() > MAX_REHEARSAL_FILE_BYTES {
        return Err(CliError::Rehearse(format!(
            "rehearsal file '{}' exceeds maximum size of {} bytes",
            escape(path.as_os_str().as_encoded_bytes()),
            MAX_REHEARSAL_FILE_BYTES
        )));
    }
    let bytes = fs::read(path).map_err(|source| CliError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let sha384 = format!(
        "{}:{}",
        HashAlgorithm::Sha384.name(),
        hex::encode(HashAlgorithm::Sha384.digest(&bytes))
    );
    let text = String::from_utf8(bytes).map_err(|_| {
        CliError::Rehearse(format!(
            "rehearsal file '{}' is not valid UTF-8",
            escape(path.as_os_str().as_encoded_bytes())
        ))
    })?;
    let (rehearsal, stage) = parse_rehearsal_json(&text)?;
    Ok(LoadedRehearsal {
        rehearsal,
        stage,
        sha384,
    })
}

/// Loads a saved `ord rehearse plan --json` file and fail-closed verifies that:
/// - the file is `pqvcs/rehearsal/v1` with `stage: "plan"`,
/// - wave `wave_num` exists, is `verified: true`, and has a pinned `tree` digest,
/// - the pinned base head and base tree digest match the local repository,
/// - every member of `wave_num` still resolves to its pinned head digest and to
///   a readable local Ord revision, and
/// - when `strict_all_candidates` is `true`, every other local branch,
///   secondary workspace, and Git ref in the rehearsal also still resolves to
///   its pinned head digest.
pub fn load_and_verify_rehearsal_wave(
    repo: &Repo,
    idx: &OpIndex,
    path: &Path,
    wave_num: usize,
    strict_all_candidates: bool,
) -> Result<VerifiedRehearsalWave, CliError> {
    if wave_num == 0 {
        return Err(CliError::Rehearse(
            "wave number must be at least 1".to_owned(),
        ));
    }

    let loaded = read_rehearsal_file(path)?;
    if loaded.stage != "plan" {
        return Err(CliError::Rehearse(format!(
            "refusing rehearsal file: expected stage 'plan' (got '{}'); run 'ord rehearse plan --json' to produce a landable wave plan",
            loaded.stage
        )));
    }

    let rehearsal = loaded.rehearsal;
    let wave_plan = rehearsal.waves.as_ref().ok_or_else(|| {
        CliError::Rehearse(
            "refusing rehearsal file: stage 'plan' is missing the 'waves' section".to_owned(),
        )
    })?;
    let wave_row = wave_plan
        .waves
        .iter()
        .find(|w| w.wave == wave_num)
        .ok_or_else(|| {
            CliError::Rehearse(format!(
                "wave {wave_num} was not found in rehearsal plan (available waves: {})",
                wave_plan.waves.len()
            ))
        })?;
    if !wave_row.verified {
        return Err(CliError::Rehearse(format!(
            "refusing unverified wave {wave_num}: only verified conflict-free waves can be landed"
        )));
    }
    let expected_tree_str = wave_row.tree.as_deref().ok_or_else(|| {
        CliError::Rehearse(format!(
            "refusing wave {wave_num}: missing pinned aggregate tree digest"
        ))
    })?;
    let expected_tree = ObjectId::parse(expected_tree_str).map_err(|err| {
        CliError::Rehearse(format!(
            "refusing wave {wave_num}: invalid pinned tree digest '{expected_tree_str}': {err}"
        ))
    })?;
    if wave_row.members.is_empty() {
        return Err(CliError::Rehearse(format!(
            "refusing wave {wave_num}: wave contains no candidates"
        )));
    }

    let hash_alg = repo.config().hash;
    let git = GitAccess::open(repo);

    // 1. Verify pinned base head and base tree against the local repository.
    let base_tree = verify_base_tree(repo, &git, hash_alg, &rehearsal.base)?;
    let mut verifier = RehearsalVerifier::new(repo, idx, &git, hash_alg);
    let base_rev = match verifier.verify_head(None, &rehearsal.base.head, "base")? {
        VerifiedHead::Ord(id) => id,
        VerifiedHead::Git => verifier.resolve_head_to_ord_rev(&rehearsal.base.head, "base")?,
    };

    // 2. Verify + resolve every wave member (once per member).
    let mut verified_member_indices = BTreeSet::new();
    let mut member_revs = Vec::with_capacity(wave_row.members.len());
    for placement in &wave_row.members {
        let cand = rehearsal.candidates.get(placement.index).ok_or_else(|| {
            CliError::Rehearse(format!(
                "refusing wave {wave_num}: member index {} is out of bounds",
                placement.index
            ))
        })?;
        if cand.state != CandidateState::Rehearsed {
            return Err(CliError::Rehearse(format!(
                "refusing wave {wave_num}: member '{}' has state '{}' instead of 'rehearsed'",
                candidate_label(cand),
                cand.state.label()
            )));
        }
        let head = cand.head.as_deref().ok_or_else(|| {
            CliError::Rehearse(format!(
                "refusing wave {wave_num}: member '{}' has no pinned head",
                candidate_label(cand)
            ))
        })?;
        let verified = if verified_member_indices.insert(placement.index) {
            Some(verifier.verify_head(
                Some((cand.source, cand.name.as_str())),
                head,
                "wave member",
            )?)
        } else {
            None
        };
        let rev = match verified {
            Some(VerifiedHead::Ord(id)) => id,
            _ => verifier.resolve_head_to_ord_rev(head, &candidate_label(cand))?,
        };
        member_revs.push(rev);
    }

    // 3. In strict mode, also verify every remaining local branch, workspace,
    //    and Git ref in the rehearsal plan.
    if strict_all_candidates {
        for (cand_idx, cand) in rehearsal.candidates.iter().enumerate() {
            if verified_member_indices.contains(&cand_idx) {
                continue;
            }
            if matches!(
                cand.source,
                Source::OrdBranch | Source::OrdWorkspace | Source::GitRef
            ) && let Some(head) = cand.head.as_deref()
            {
                let _ = verifier.verify_head(
                    Some((cand.source, cand.name.as_str())),
                    head,
                    "candidate",
                )?;
            }
        }
    }

    Ok(VerifiedRehearsalWave {
        wave: wave_num,
        base_rev,
        base_tree,
        member_revs,
        expected_tree,
    })
}

/// Outcome of verifying a pinned head without computing a digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum VerifiedHead {
    /// Verified local Ord change revision.
    Ord(ObjectId),
    /// Verified local Git commit.
    Git,
}

#[cfg(test)]
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VerificationStats {
    pub(crate) view_loads: usize,
    pub(crate) git_list_refs_calls: usize,
    pub(crate) git_resolve_calls: usize,
    pub(crate) ord_store_gets: usize,
    pub(crate) ord_change_decodes: usize,
    pub(crate) head_digests_computed: usize,
}

struct IndexedView {
    branches: HashMap<String, String>,
    workspaces: HashMap<String, String>,
}

/// Scoped, lazy cache for one read-locked rehearsal verification pass.
pub(crate) struct RehearsalVerifier<'a> {
    repo: &'a Repo,
    idx: &'a OpIndex,
    git: &'a GitAccess,
    hash_alg: HashAlgorithm,
    view_cache: Option<Option<IndexedView>>,
    git_refs: Option<Option<HashMap<String, String>>>,
    verified_ord_heads: HashSet<ObjectId>,
    ord_digests: HashMap<ObjectId, String>,
    verified_git_commits: HashSet<String>,
    git_digests: HashMap<String, String>,
    git_mapping: Option<mapping::Mapping>,
    #[cfg(test)]
    stats: VerificationStats,
}

impl<'a> RehearsalVerifier<'a> {
    pub(crate) fn new(
        repo: &'a Repo,
        idx: &'a OpIndex,
        git: &'a GitAccess,
        hash_alg: HashAlgorithm,
    ) -> Self {
        Self {
            repo,
            idx,
            git,
            hash_alg,
            view_cache: None,
            git_refs: None,
            verified_ord_heads: HashSet::new(),
            ord_digests: HashMap::new(),
            verified_git_commits: HashSet::new(),
            git_digests: HashMap::new(),
            git_mapping: None,
            #[cfg(test)]
            stats: VerificationStats::default(),
        }
    }

    #[cfg(test)]
    pub(crate) fn stats(&self) -> VerificationStats {
        self.stats
    }

    fn indexed_view(&mut self) -> Result<Option<&IndexedView>, CliError> {
        if self.view_cache.is_none() {
            let indexed = match self.idx.current_view() {
                Some(vid) => {
                    #[cfg(test)]
                    {
                        self.stats.view_loads += 1;
                    }
                    let view = load_view(self.repo.store(), vid)?;
                    let mut branches = HashMap::with_capacity(view.branches().len());
                    for (name, id) in view.branches() {
                        branches
                            .entry(escape(name))
                            .or_insert_with(|| render_id(id));
                    }
                    let mut workspaces = HashMap::with_capacity(view.workspaces().len());
                    for (name, id) in view.workspaces() {
                        if name.as_slice() != View::DEFAULT_WORKSPACE {
                            workspaces
                                .entry(escape(name))
                                .or_insert_with(|| render_id(id));
                        }
                    }
                    Some(IndexedView {
                        branches,
                        workspaces,
                    })
                }
                None => None,
            };
            self.view_cache = Some(indexed);
        }
        Ok(self.view_cache.as_ref().and_then(Option::as_ref))
    }

    fn check_ord_named_ref(
        &mut self,
        named_ref: Option<(Source, &str)>,
        head: &str,
        role: &str,
    ) -> Result<(), CliError> {
        let (kind, target_name) = match named_ref {
            Some((Source::OrdBranch, name)) => ("branch", name),
            Some((Source::OrdWorkspace, name)) => ("workspace", name),
            _ => return Ok(()),
        };
        let current = self.indexed_view()?.and_then(|view| {
            let map = if kind == "branch" {
                &view.branches
            } else {
                &view.workspaces
            };
            map.get(target_name).map(String::as_str)
        });
        match current {
            Some(actual) if actual == head => Ok(()),
            Some(actual) => Err(CliError::Rehearse(format!(
                "refusing stale rehearsal: {role} ord {kind} '{target_name}' moved (pinned '{head}', local '{actual}')"
            ))),
            None => Err(CliError::Rehearse(format!(
                "refusing stale rehearsal: {role} ord {kind} '{target_name}' no longer exists locally"
            ))),
        }
    }

    fn check_git_ref(
        &mut self,
        ctx: &GitCtx,
        ref_name: &str,
        head: &str,
        role: &str,
    ) -> Result<(), CliError> {
        if self.git_refs.is_none() {
            #[cfg(test)]
            {
                self.stats.git_list_refs_calls += 1;
            }
            let cached = match ctx.list_refs() {
                Ok(refs) => {
                    let mut map = HashMap::with_capacity(refs.len());
                    for (name, oid) in refs {
                        map.entry(name).or_insert(oid);
                    }
                    Some(map)
                }
                Err(_) => None,
            };
            self.git_refs = Some(cached);
        }
        if let Some(actual) = self
            .git_refs
            .as_ref()
            .and_then(Option::as_ref)
            .and_then(|refs| refs.get(ref_name))
        {
            if actual == head {
                return Ok(());
            }
            return Err(CliError::Rehearse(format!(
                "refusing stale rehearsal: {role} Git ref '{ref_name}' moved (pinned '{head}', local '{actual}')"
            )));
        }
        #[cfg(test)]
        {
            self.stats.git_resolve_calls += 1;
        }
        match ctx.resolve(ref_name) {
            Resolved::Oid(actual) if actual == head => Ok(()),
            Resolved::Oid(actual) => Err(CliError::Rehearse(format!(
                "refusing stale rehearsal: {role} Git ref '{ref_name}' moved (pinned '{head}', local '{actual}')"
            ))),
            Resolved::NotFound => Err(CliError::Rehearse(format!(
                "refusing stale rehearsal: {role} Git ref '{ref_name}' no longer exists locally"
            ))),
            Resolved::FormatMismatch(_) => Err(CliError::Rehearse(format!(
                "refusing stale rehearsal: {role} Git ref '{ref_name}' has a format mismatch"
            ))),
            Resolved::Failed(msg) => Err(CliError::Rehearse(format!(
                "cannot verify {role} Git ref '{ref_name}': {msg}"
            ))),
        }
    }

    fn read_and_validate_ord_change(
        &mut self,
        id: &ObjectId,
        head: &str,
        role: &str,
    ) -> Result<Vec<u8>, CliError> {
        #[cfg(test)]
        {
            self.stats.ord_store_gets += 1;
        }
        let raw = self.repo.store().get(id).map_err(|_| {
            CliError::Rehearse(format!(
                "refusing stale rehearsal: {role} revision '{head}' is missing from the local object store"
            ))
        })?;
        if !self.verified_ord_heads.contains(id) {
            #[cfg(test)]
            {
                self.stats.ord_change_decodes += 1;
            }
            let _ = Change::decode(&raw)
                .map_err(|err| CliError::from(KernelError::from(err)))
                .map_err(|err| {
                    CliError::Rehearse(format!(
                        "refusing stale rehearsal: {role} revision '{head}' is not a readable change: {err}"
                    ))
                })?;
            self.verified_ord_heads.insert(id.clone());
        }
        Ok(raw)
    }

    fn digest_bytes(&mut self, raw: &[u8]) -> String {
        #[cfg(test)]
        {
            self.stats.head_digests_computed += 1;
        }
        format!(
            "{}:{}",
            self.hash_alg.name(),
            hex::encode(self.hash_alg.digest(raw))
        )
    }

    /// Verifies that `head` exists in the local repository and that any named
    /// local branch, secondary workspace, or Git ref still resolves to `head`,
    /// without computing a head digest.
    pub(crate) fn verify_head(
        &mut self,
        named_ref: Option<(Source, &str)>,
        head: &str,
        role: &str,
    ) -> Result<VerifiedHead, CliError> {
        if head.contains(':') {
            self.check_ord_named_ref(named_ref, head, role)?;
            let id = ObjectId::parse(head).map_err(|err| {
                CliError::Rehearse(format!("invalid {role} revision id '{head}': {err}"))
            })?;
            if !self.verified_ord_heads.contains(&id) {
                let _ = self.read_and_validate_ord_change(&id, head, role)?;
            }
            return Ok(VerifiedHead::Ord(id));
        }

        if let Some((Source::OrdBranch | Source::OrdWorkspace, name)) = named_ref {
            return Err(CliError::Rehearse(format!(
                "invalid rehearsal JSON: {role} '{name}' must pin an ord revision id, got '{head}'"
            )));
        }

        let GitAccess::Ready(ctx) = self.git else {
            return Err(CliError::Rehearse(format!(
                "cannot verify {role} Git commit '{head}': Git is not readable in this repository"
            )));
        };
        if let Some((Source::GitRef, ref_name)) = named_ref {
            self.check_git_ref(ctx, ref_name, head, role)?;
        }
        if !self.verified_git_commits.contains(head) {
            let _ = ctx.read_commit_body(head).map_err(|_| {
                CliError::Rehearse(format!(
                    "refusing stale rehearsal: {role} Git commit '{head}' is missing or unreadable in the local repository"
                ))
            })?;
            self.verified_git_commits.insert(head.to_owned());
        }
        Ok(VerifiedHead::Git)
    }

    /// Verifies that `head` exists in the local repository, that any named
    /// local branch, secondary workspace, or Git ref still resolves to `head`,
    /// and returns its `<alg>:<hex>` digest.
    pub(crate) fn verify_and_digest_head(
        &mut self,
        named_ref: Option<(Source, &str)>,
        head: &str,
        role: &str,
    ) -> Result<String, CliError> {
        if head.contains(':') {
            self.check_ord_named_ref(named_ref, head, role)?;
            let id = ObjectId::parse(head).map_err(|err| {
                CliError::Rehearse(format!("invalid {role} revision id '{head}': {err}"))
            })?;
            if let Some(digest) = self.ord_digests.get(&id) {
                return Ok(digest.clone());
            }
            let raw = self.read_and_validate_ord_change(&id, head, role)?;
            let digest = self.digest_bytes(&raw);
            self.ord_digests.insert(id, digest.clone());
            return Ok(digest);
        }

        if let Some((Source::OrdBranch | Source::OrdWorkspace, name)) = named_ref {
            return Err(CliError::Rehearse(format!(
                "invalid rehearsal JSON: {role} '{name}' must pin an ord revision id, got '{head}'"
            )));
        }

        let GitAccess::Ready(ctx) = self.git else {
            return Err(CliError::Rehearse(format!(
                "cannot verify {role} Git commit '{head}': Git is not readable in this repository"
            )));
        };
        if let Some((Source::GitRef, ref_name)) = named_ref {
            self.check_git_ref(ctx, ref_name, head, role)?;
        }
        if let Some(digest) = self.git_digests.get(head) {
            return Ok(digest.clone());
        }
        let raw = ctx.read_commit_body(head).map_err(|_| {
            CliError::Rehearse(format!(
                "refusing stale rehearsal: {role} Git commit '{head}' is missing or unreadable in the local repository"
            ))
        })?;
        self.verified_git_commits.insert(head.to_owned());
        let digest = self.digest_bytes(&raw);
        self.git_digests.insert(head.to_owned(), digest.clone());
        Ok(digest)
    }

    pub(crate) fn resolve_head_to_ord_rev(
        &mut self,
        head: &str,
        role: &str,
    ) -> Result<ObjectId, CliError> {
        if head.contains(':') {
            let id = ObjectId::parse(head).map_err(|err| {
                CliError::Rehearse(format!("invalid {role} revision id '{head}': {err}"))
            })?;
            if self.verified_ord_heads.contains(&id) {
                return Ok(id);
            }
            #[cfg(test)]
            {
                self.stats.ord_store_gets += 1;
                self.stats.ord_change_decodes += 1;
            }
            let raw = self.repo.store().get(&id).map_err(|err| {
                CliError::Rehearse(format!(
                    "cannot land wave: {role} revision '{head}' is not a readable change: {}",
                    CliError::from(err)
                ))
            })?;
            let _ = Change::decode(&raw)
                .map_err(|err| CliError::from(KernelError::from(err)))
                .map_err(|err| {
                    CliError::Rehearse(format!(
                        "cannot land wave: {role} revision '{head}' is not a readable change: {err}"
                    ))
                })?;
            self.verified_ord_heads.insert(id.clone());
            return Ok(id);
        }

        let GitAccess::Ready(ctx) = self.git else {
            return Err(CliError::Rehearse(format!(
                "cannot resolve {role} Git commit '{head}' to an ord revision: Git is not readable in this repository"
            )));
        };
        let git_id = hex::decode(head)
            .ok()
            .and_then(|bytes| GitId::new(ctx.format, &bytes).ok())
            .ok_or_else(|| CliError::Rehearse(format!("invalid {role} Git commit id '{head}'")))?;
        let map = match &mut self.git_mapping {
            Some(m) => m,
            None => self
                .git_mapping
                .insert(mapping::load_read_only(self.repo, self.idx)?),
        };
        let rev = map.revision_for_git(&git_id).cloned().ok_or_else(|| {
            CliError::Rehearse(format!(
                "cannot land wave: {role} Git commit '{head}' is not imported into the local ord repository; run `ord git sync` and re-run `ord rehearse plan --json`"
            ))
        })?;
        if !self.verified_ord_heads.contains(&rev) {
            #[cfg(test)]
            {
                self.stats.ord_store_gets += 1;
                self.stats.ord_change_decodes += 1;
            }
            let raw = self.repo.store().get(&rev).map_err(|err| {
                CliError::Rehearse(format!(
                    "cannot land wave: mapped {role} revision '{}' is not readable: {}",
                    render_id(&rev),
                    CliError::from(err)
                ))
            })?;
            let _ = Change::decode(&raw)
                .map_err(|err| CliError::from(KernelError::from(err)))
                .map_err(|err| {
                    CliError::Rehearse(format!(
                        "cannot land wave: mapped {role} revision '{}' is not readable: {err}",
                        render_id(&rev)
                    ))
                })?;
            self.verified_ord_heads.insert(rev.clone());
        }
        Ok(rev)
    }
}

/// Verifies that the local tree of `base.head` matches `base.tree` and returns
/// the verified [`ObjectId`].
pub(crate) fn verify_base_tree(
    repo: &Repo,
    git: &GitAccess,
    hash_alg: HashAlgorithm,
    base: &BasePin,
) -> Result<ObjectId, CliError> {
    let overlay = ScanOverlayStore::new(repo.store(), hash_alg);
    let loader = Loader::new(repo, &overlay, git, &base.head).map_err(|err| {
        CliError::Rehearse(format!(
            "cannot verify pinned base '{}' against the local repository: {err}",
            base.head
        ))
    })?;
    let actual_base_tree_id = loader.base_tree().clone();
    let actual_base_tree = render_id(&actual_base_tree_id);
    if actual_base_tree != base.tree {
        return Err(CliError::Rehearse(format!(
            "refusing stale or altered rehearsal: base '{}' tree digest mismatch (pinned '{}', local '{}')",
            base.head, base.tree, actual_base_tree
        )));
    }
    Ok(actual_base_tree_id)
}
