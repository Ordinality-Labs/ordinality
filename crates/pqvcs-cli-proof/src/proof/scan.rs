use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::rc::Rc;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::ObjectFormat;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;
use pqvcs_wire_proofs::change_proof::{
    proposal_digest as canonical_proposal_digest, proposal_record as build_proposal_record,
    PCC_MAX_OBJECTS, PCC_MAX_PATHS,
};

use crate::keys::Signer;
use crate::ops::OpIndex;
use crate::repo::Repo;
use crate::wc::portable::NameFolding;
use crate::wc::scan::{scan_revision, RevisionScan};
use crate::wc::tree::{join, TreeBudget};
use pqvcs_cli_git::bridge_context::BridgeContext;

use super::git_bridge::{self, observe_git};
use super::{
    AuthorityScope, CaptureInput, CapturedSnapshot, ProofSnapshot, ProofSnapshotError,
    ProposalSnapshot, RepositorySnapshot, DIGEST_LEN,
};

pub(super) fn array48(bytes: &[u8]) -> Result<[u8; DIGEST_LEN], ProofSnapshotError> {
    if bytes.len() != DIGEST_LEN {
        return Err(ProofSnapshotError::UnsupportedHash);
    }
    let mut out = [0; DIGEST_LEN];
    out.copy_from_slice(bytes);
    Ok(out)
}

pub(super) fn object48(id: &ObjectId) -> Result<[u8; DIGEST_LEN], ProofSnapshotError> {
    if id.alg() != HashAlgorithm::Sha384 {
        return Err(ProofSnapshotError::UnsupportedHash);
    }
    array48(id.digest())
}

pub(super) fn decode_tree(
    store: &dyn ObjectStore,
    id: &ObjectId,
) -> Result<Tree, ProofSnapshotError> {
    Ok(Tree::decode(&store.get(id)?).map_err(KernelError::from)?)
}

pub(super) fn decode_change(
    store: &dyn ObjectStore,
    id: &ObjectId,
) -> Result<Change, ProofSnapshotError> {
    Ok(Change::decode(&store.get(id)?).map_err(KernelError::from)?)
}

pub(super) struct ChangedTargets {
    pub(super) old: Option<ObjectId>,
    pub(super) new: Option<ObjectId>,
}

pub(super) enum EntryClass {
    ExpandedDir(Rc<Tree>),
    Leaf,
}

pub(super) struct DiffContext<'a> {
    pub(super) store: &'a dyn ObjectStore,
    pub(super) budget: TreeBudget,
    pub(super) tree_cache: HashMap<ObjectId, Rc<Tree>>,
    pub(super) changed: BTreeMap<Vec<u8>, ChangedTargets>,
}

impl<'a> DiffContext<'a> {
    pub(super) fn new(store: &'a dyn ObjectStore) -> Self {
        Self {
            store,
            budget: TreeBudget::default(),
            tree_cache: HashMap::new(),
            changed: BTreeMap::new(),
        }
    }

    pub(super) fn try_decode_tree(
        &mut self,
        id: &ObjectId,
    ) -> Result<Option<Rc<Tree>>, ProofSnapshotError> {
        if let Some(tree) = self.tree_cache.get(id) {
            return Ok(Some(Rc::clone(tree)));
        }
        let bytes = self.store.get(id)?;
        match Tree::decode(&bytes) {
            Ok(tree) => {
                let tree = Rc::new(tree);
                self.tree_cache.insert(id.clone(), Rc::clone(&tree));
                Ok(Some(tree))
            }
            Err(_) => Ok(None),
        }
    }

    pub(super) fn classify_entry(
        &mut self,
        entry: &TreeEntry,
    ) -> Result<EntryClass, ProofSnapshotError> {
        if entry.kind != EntryKind::Directory {
            return Ok(EntryClass::Leaf);
        }
        if let Some(sub) = self.try_decode_tree(&entry.target)?
            && !sub.entries().is_empty()
        {
            return Ok(EntryClass::ExpandedDir(sub));
        }
        Ok(EntryClass::Leaf)
    }

    pub(super) fn record_change(
        &mut self,
        path: Vec<u8>,
        targets: ChangedTargets,
    ) -> Result<(), ProofSnapshotError> {
        if self.changed.len() >= PCC_MAX_PATHS && !self.changed.contains_key(&path) {
            return Err(ProofSnapshotError::TooManyPaths);
        }
        self.changed.insert(path, targets);
        Ok(())
    }

    pub(super) fn collect_tree_leaves(
        &mut self,
        tree: &Tree,
        prefix: &[u8],
        depth: usize,
        is_new: bool,
    ) -> Result<(), ProofSnapshotError> {
        self.budget.enter_raw(
            depth,
            prefix.len(),
            tree.entries().iter().map(|entry| entry.name.len()),
        )?;
        let child_depth = depth.saturating_add(1);
        for entry in tree.entries() {
            let path = join(prefix, &entry.name);
            match self.classify_entry(entry)? {
                EntryClass::ExpandedDir(sub) => {
                    self.collect_tree_leaves(&sub, &path, child_depth, is_new)?;
                }
                EntryClass::Leaf => {
                    let targets = if is_new {
                        ChangedTargets {
                            old: None,
                            new: Some(entry.target.clone()),
                        }
                    } else {
                        ChangedTargets {
                            old: Some(entry.target.clone()),
                            new: None,
                        }
                    };
                    self.record_change(path, targets)?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn collect_entry_leaves(
        &mut self,
        entry: &TreeEntry,
        prefix: &[u8],
        depth: usize,
        is_new: bool,
    ) -> Result<(), ProofSnapshotError> {
        let path = join(prefix, &entry.name);
        match self.classify_entry(entry)? {
            EntryClass::ExpandedDir(sub) => {
                self.collect_tree_leaves(&sub, &path, depth.saturating_add(1), is_new)
            }
            EntryClass::Leaf => {
                let targets = if is_new {
                    ChangedTargets {
                        old: None,
                        new: Some(entry.target.clone()),
                    }
                } else {
                    ChangedTargets {
                        old: Some(entry.target.clone()),
                        new: None,
                    }
                };
                self.record_change(path, targets)
            }
        }
    }
}

pub(super) fn insert_verified_object(
    set: &mut BTreeSet<[u8; DIGEST_LEN]>,
    id: &ObjectId,
) -> Result<(), ProofSnapshotError> {
    set.insert(object48(id)?);
    if set.len() > PCC_MAX_OBJECTS {
        return Err(ProofSnapshotError::TooManyObjects);
    }
    Ok(())
}

pub(super) fn insert_object(
    store: &dyn ObjectStore,
    set: &mut BTreeSet<[u8; DIGEST_LEN]>,
    id: &ObjectId,
) -> Result<(), ProofSnapshotError> {
    let digest = object48(id)?;
    if set.contains(&digest) {
        return Ok(());
    }
    let _ = store.get(id)?;
    set.insert(digest);
    if set.len() > PCC_MAX_OBJECTS {
        return Err(ProofSnapshotError::TooManyObjects);
    }
    Ok(())
}

pub(super) fn has_path_at_or_under(paths: &[Vec<u8>], prefix: &mut Vec<u8>) -> bool {
    if paths
        .binary_search_by(|path| path.as_slice().cmp(prefix.as_slice()))
        .is_ok()
    {
        return true;
    }
    prefix.push(b'/');
    let idx = paths.partition_point(|path| path.as_slice() < prefix.as_slice());
    let matched = paths
        .get(idx)
        .is_some_and(|path| path.starts_with(prefix.as_slice()));
    prefix.pop();
    matched
}

pub(super) fn collect_tree_objects_at(
    store: &dyn ObjectStore,
    tree_id: &ObjectId,
    tree: &Tree,
    prefix: &[u8],
    paths: &[Vec<u8>],
    tree_cache: &HashMap<ObjectId, Rc<Tree>>,
    out: &mut BTreeSet<[u8; DIGEST_LEN]>,
) -> Result<(), ProofSnapshotError> {
    insert_verified_object(out, tree_id)?;
    if paths.is_empty() {
        return Ok(());
    }
    for entry in tree.entries() {
        if entry.kind != EntryKind::Directory {
            continue;
        }
        let mut child = join(prefix, &entry.name);
        if !has_path_at_or_under(paths, &mut child) {
            continue;
        }
        if let Some(sub) = tree_cache.get(&entry.target) {
            collect_tree_objects_at(store, &entry.target, sub, &child, paths, tree_cache, out)?;
        } else {
            let bytes = store.get(&entry.target)?;
            insert_verified_object(out, &entry.target)?;
            if let Ok(sub) = Tree::decode(&bytes) {
                collect_tree_objects_at(
                    store,
                    &entry.target,
                    &sub,
                    &child,
                    paths,
                    tree_cache,
                    out,
                )?;
            }
        }
    }
    Ok(())
}

pub(super) fn object_set<'a>(
    store: &dyn ObjectStore,
    root_id: &ObjectId,
    root_tree: &Tree,
    targets: impl IntoIterator<Item = &'a ObjectId>,
    paths: &[Vec<u8>],
    fixed_verified: &[ObjectId],
    tree_cache: &HashMap<ObjectId, Rc<Tree>>,
) -> Result<Vec<[u8; DIGEST_LEN]>, ProofSnapshotError> {
    let mut set = BTreeSet::new();
    for id in fixed_verified {
        insert_verified_object(&mut set, id)?;
    }
    for target in targets {
        if tree_cache.contains_key(target) {
            insert_verified_object(&mut set, target)?;
        } else {
            insert_object(store, &mut set, target)?;
        }
    }
    collect_tree_objects_at(store, root_id, root_tree, b"", paths, tree_cache, &mut set)?;
    Ok(set.into_iter().collect())
}

pub(super) fn changed_path_shape_error(path: &[u8]) -> Option<&'static str> {
    if path.is_empty() {
        return Some("empty path");
    }
    if path.first() == Some(&b'/') {
        return Some("rooted path");
    }
    if path.first().is_some_and(|byte| byte.is_ascii_alphabetic()) && path.get(1) == Some(&b':') {
        return Some("rooted path");
    }
    if path.contains(&0) {
        return Some("NUL byte");
    }
    if path
        .split(|byte| *byte == b'/')
        .any(|segment| segment.is_empty() || segment == b"." || segment == b"..")
    {
        return Some("empty or traversing segment");
    }
    None
}

/// Returns the exact byte-wise sorted changed paths after validating the
/// producer-side repository-relative shape. This deliberately does not rewrite
/// separators or other bytes: signed and POSIX byte names remain literal.
pub(super) fn canonical_changed_paths(
    changed: &BTreeMap<Vec<u8>, ChangedTargets>,
    folding: NameFolding,
) -> Result<Vec<Vec<u8>>, ProofSnapshotError> {
    let mut paths = Vec::with_capacity(changed.len());
    let mut folded = BTreeMap::new();
    for (path, targets) in changed {
        if let Some(reason) = changed_path_shape_error(path) {
            return Err(ProofSnapshotError::NonCanonicalChangedPath(reason));
        }
        if folding.any() {
            let key = folding.path_key(path);
            folded.entry(key).or_insert_with(Vec::new).push(targets);
        }
        paths.push(path.clone());
    }
    for group in folded.values() {
        if group.len() > 1 {
            let rename_pair = group.len() == 2
                && group
                    .iter()
                    .any(|targets| targets.old.is_some() && targets.new.is_none())
                && group
                    .iter()
                    .any(|targets| targets.old.is_none() && targets.new.is_some());
            if !rename_pair {
                return Err(ProofSnapshotError::NormalizationCollision);
            }
        }
    }
    Ok(paths)
}
pub(super) fn canonical_object_list(
    ids: &[ObjectId],
) -> Result<Vec<[u8; DIGEST_LEN]>, ProofSnapshotError> {
    let mut set = BTreeSet::new();
    for id in ids {
        if !set.insert(object48(id)?) {
            return Err(ProofSnapshotError::DuplicateObject);
        }
    }
    Ok(set.into_iter().collect())
}

pub(super) fn object_format_name(format: ObjectFormat) -> &'static [u8] {
    match format {
        ObjectFormat::Sha1 => b"sha1",
        ObjectFormat::Sha256 => b"sha256",
    }
}

/// Captures a typed proof snapshot from an already computed scan.
///
/// `idx` must be the unmutated index passed to [`scan_revision`]. The scan's
/// WC_State is left unsaved and no operation is appended.
pub fn capture_scan(
    repo: &Repo,
    idx: &OpIndex,
    scan: &RevisionScan,
    input: CaptureInput<'_>,
) -> Result<ProofSnapshot, ProofSnapshotError> {
    capture_scan_with_store(repo, idx, scan, input, repo.store(), None)
}

/// [`capture_scan`] using the object store that holds scan output objects.
pub fn capture_scan_with_store(
    repo: &Repo,
    idx: &OpIndex,
    scan: &RevisionScan,
    input: CaptureInput<'_>,
    store: &dyn ObjectStore,
    bridge: Option<&mut BridgeContext>,
) -> Result<ProofSnapshot, ProofSnapshotError> {
    let (agent_run_id, delegation_id) = match input.signer {
        Signer::Device(_) => (None, None),
        Signer::Agent {
            run, delegation_id, ..
        } => (Some(*run), Some(array48(delegation_id)?)),
    };
    capture_scan_with_store_actor(
        repo,
        idx,
        scan,
        input.authority,
        input.intent,
        agent_run_id,
        delegation_id,
        store,
        bridge,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn capture_scan_with_store_actor(
    repo: &Repo,
    idx: &OpIndex,
    scan: &RevisionScan,
    authority: AuthorityScope,
    intent_bytes: &[u8],
    agent_run_id: Option<[u8; 16]>,
    delegation_id: Option<[u8; DIGEST_LEN]>,
    store: &dyn ObjectStore,
    bridge: Option<&mut BridgeContext>,
) -> Result<ProofSnapshot, ProofSnapshotError> {
    if repo.config().hash != HashAlgorithm::Sha384 {
        return Err(ProofSnapshotError::UnsupportedHash);
    }
    let view_id = idx
        .current_view()
        .cloned()
        .ok_or(ProofSnapshotError::NoCurrentView)?;
    let view = View::decode(&store.get(&view_id)?).map_err(KernelError::from)?;
    let previous_change = decode_change(store, &view.working_copy)?;
    let (previous_revision, previous_tree) = match previous_change.parents.first() {
        Some(parent) => (parent.clone(), decode_change(store, parent)?.tree),
        None => (view.working_copy.clone(), previous_change.tree),
    };
    let last = idx.ops().last().ok_or(ProofSnapshotError::NoCurrentView)?;
    let previous_log_position =
        u64::try_from(last.position).map_err(|_| ProofSnapshotError::InconsistentScan)?;

    let Some((new_view, new_revision_id)) = &scan.changed else {
        return Err(ProofSnapshotError::UnchangedScan);
    };
    let new_change = decode_change(store, new_revision_id)?;
    let new_view_bytes = new_view.encode()?;
    let new_view_id = ObjectId::of_encoded(repo.config().hash, &new_view_bytes);
    if store.get(&new_view_id)? != new_view_bytes {
        return Err(ProofSnapshotError::InconsistentScan);
    }
    let old_root = Rc::new(decode_tree(store, &previous_tree)?);
    let mut diff = DiffContext::new(store);
    diff.tree_cache
        .insert(previous_tree.clone(), Rc::clone(&old_root));
    let new_root = if new_change.tree == previous_tree {
        Rc::clone(&old_root)
    } else {
        let tree = Rc::new(decode_tree(store, &new_change.tree)?);
        diff.tree_cache
            .insert(new_change.tree.clone(), Rc::clone(&tree));
        diff.diff_trees(&old_root, &tree, b"", 0)?;
        tree
    };
    let paths = canonical_changed_paths(&diff.changed, repo.config().name_folding())?;
    let input_objects = object_set(
        store,
        &previous_tree,
        &old_root,
        diff.changed.values().filter_map(|t| t.old.as_ref()),
        &paths,
        &[
            view_id.clone(),
            previous_revision.clone(),
            previous_tree.clone(),
        ],
        &diff.tree_cache,
    )?;
    let output_objects = object_set(
        store,
        &new_change.tree,
        &new_root,
        diff.changed.values().filter_map(|t| t.new.as_ref()),
        &paths,
        &[
            new_view_id.clone(),
            new_revision_id.clone(),
            new_change.tree.clone(),
        ],
        &diff.tree_cache,
    )?;

    let intent = array48(&HashAlgorithm::Sha384.digest(intent_bytes))?;

    let mut proposal = ProposalSnapshot {
        change_id: object48(new_revision_id)?,
        parent_ids: canonical_object_list(&new_change.parents)?,
        paths,
        input_object_ids: input_objects,
        output_object_ids: output_objects,
        intent_digest: intent,
        agent_run_id,
        delegation_id,
        proposal_digest: [0; DIGEST_LEN],
    };
    let unsigned = build_proposal_record(proposal.record_fields([0; DIGEST_LEN]))?;
    proposal.proposal_digest = canonical_proposal_digest(&unsigned)?;
    // Rebuild once with the digest so the exact evidence record is validated too.
    let _ = build_proposal_record(proposal.record_fields(proposal.proposal_digest))?;

    let repository = RepositorySnapshot {
        repository_id: repo.config().repository,
        repository_format: repo.config().format,
        hash_algorithm: repo.config().hash.name().as_bytes().to_vec(),
        profile: repo.config().profile.id().to_vec(),
        previous_revision: object48(&previous_revision)?,
        previous_view: object48(&view_id)?,
        previous_tree: object48(&previous_tree)?,
        previous_log_position,
        git: observe_git(repo, idx, bridge)?,
    };
    let snapshot = ProofSnapshot {
        authority,
        repository,
        proposal,
    };
    // Validate the complete repository projection at capture time.
    let _ = snapshot.repository_record()?;
    Ok(snapshot)
}

/// Scans the working copy and captures the resulting proposal snapshot.
///
/// This is a proof-specific preparation primitive. It deliberately does not
/// perform the normal command prepare/finish lifecycle and never records the
/// scan operation.
pub fn capture_working_copy(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    input: CaptureInput<'_>,
) -> Result<CapturedSnapshot, ProofSnapshotError> {
    let scan = scan_revision(repo, idx, include)?;
    let snapshot = capture_scan(repo, idx, &scan, input)?;
    Ok(CapturedSnapshot { scan, snapshot })
}

pub use crate::wc::overlay::ScanOverlayStore;

/// Scans and captures proof evidence without publishing newly scanned objects,
/// with an optional deterministic revision timestamp.
///
/// The returned overlay owns the only copies of new scan objects. Drop it for a
/// refusal, or call [`ScanOverlayStore::persist`] after authorization admits the
/// exact proposal.
pub fn capture_working_copy_ephemeral_at<'a>(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    input: CaptureInput<'_>,
    backing: &'a dyn ObjectStore,
    change_time: Option<u64>,
) -> Result<(CapturedSnapshot, ScanOverlayStore<'a>), ProofSnapshotError> {
    let overlay = ScanOverlayStore::new(backing, repo.config().hash);
    let (scan, mut bridge) =
        git_bridge::scan_ephemeral_with_context(repo, idx, include, &overlay, change_time)?;
    let snapshot = capture_scan_with_store(repo, idx, &scan, input, &overlay, Some(&mut bridge))?;
    Ok((CapturedSnapshot { scan, snapshot }, overlay))
}

/// Captures an ephemeral proof snapshot for an existing agent run without
/// requiring the agent's secret key (used by human-side warrant issuance).
#[allow(clippy::too_many_arguments)]
pub fn capture_working_copy_ephemeral_for_run(
    repo: &Repo,
    idx: &OpIndex,
    include: &[Vec<u8>],
    authority: AuthorityScope,
    intent: &[u8],
    run: [u8; 16],
    delegation_id: &[u8],
    backing: &dyn ObjectStore,
    change_time: Option<u64>,
) -> Result<ProofSnapshot, ProofSnapshotError> {
    let overlay = ScanOverlayStore::new(backing, repo.config().hash);
    let (scan, mut bridge) =
        git_bridge::scan_ephemeral_with_context(repo, idx, include, &overlay, change_time)?;
    capture_scan_with_store_actor(
        repo,
        idx,
        &scan,
        authority,
        intent,
        Some(run),
        Some(array48(delegation_id)?),
        &overlay,
        Some(&mut bridge),
    )
}
