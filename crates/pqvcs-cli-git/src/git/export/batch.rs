//! Batch-staging and coalesced flush helpers for Git export.

use std::collections::{BTreeMap, HashMap, HashSet};

use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_core::wc::tree::{CachedTrees, SnapshotTreeState, TreeCache};
use pqvcs_cli_core::CliError;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitId, GitObjectType};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, View};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::tag::Tag;
use pqvcs_kernel::KernelError;

use super::super::attributes::AttributesLoader;
use super::super::binary::Git;
use super::super::config::GitConfig;
use super::super::convert::{self, AttributeScratch, FilterState};
use super::super::drift::{ref_for_branch, ref_for_tag};
use super::super::import::tree_budget::TreeBudgetCache;
use super::super::mapping::Mapping;
use super::super::objects::{CatFile, LooseWriter};
use super::super::refs::{self, GitState};
use super::super::tag as git_tag;
use super::super::tag_oid_cache::{TagOidCache, TagOidEntry};
use super::super::tree_summary_cache::TreeSummaryCache;
use super::{
    load_from, plan_refs_with_tags, planned, ExportReport, ExportStatHints, Exporter, Objects,
};
use crate::bridge_context::DesiredHead;

/// Plans an export with the configuration already read by the sync boundary.
/// Keeping the read there ensures a refused ownership check turns the bridge
/// off before any export object is written, never after the command's own
/// Operation was recorded.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn export_with_config(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    mapping: &Mapping,
    git: &Git,
    cfg: &GitConfig,
    observed: Option<GitState>,
) -> Result<ExportReport, CliError> {
    export_with_config_and_head(repo, idx, signer, mapping, git, cfg, observed, None)
}

/// Plans an export with an optional explicit `HEAD` attachment preference.
#[allow(clippy::too_many_arguments)]
pub(crate) fn export_with_config_and_head(
    repo: &Repo,
    idx: &mut OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    mapping: &Mapping,
    git: &Git,
    cfg: &GitConfig,
    observed: Option<GitState>,
    desired_head: Option<&DesiredHead>,
) -> Result<ExportReport, CliError> {
    let Some(view_id) = idx.current_view() else {
        let observed = match observed {
            Some(state) => state,
            None => refs::read_state_with_mapping(git.git_dir(), cfg, git, Some(mapping))?,
        };
        return Ok(ExportReport {
            observed,
            updates: Vec::new(),
            peeled_targets: BTreeMap::new(),
            head: None,
            head_commit: None,
            commits: Vec::new(),
            warnings: Vec::new(),
            verified_stats: None,
        });
    };
    let batch = repo.store().batch();
    let view: View = load_from(&batch, view_id)?;
    let (report, writer, _reader) = stage_export_with_batch(
        repo,
        idx,
        signer,
        mapping,
        git,
        cfg,
        observed,
        desired_head,
        &batch,
        &view,
        None,
    )?;
    flush_export_batch_and_writer(repo, git, batch, writer)?;
    Ok(report)
}

/// Stages all Git loose objects and Ordinality `GitCommitRecord` objects for
/// `view` into the caller's `FsStoreBatch` and a returned `LooseWriter`,
/// without flushing either yet so callers can coalesce durability barriers.
#[allow(clippy::too_many_arguments)]
pub(crate) fn stage_export_with_batch(
    repo: &Repo,
    idx: &OpIndex,
    signer: &(impl SignerProvider + ?Sized),
    mapping: &Mapping,
    git: &Git,
    cfg: &GitConfig,
    observed: Option<GitState>,
    desired_head: Option<&DesiredHead>,
    batch: &pqvcs_kernel_store::FsStoreBatch,
    view: &View,
    snapshot_tree: Option<&SnapshotTreeState>,
) -> Result<(ExportReport, LooseWriter, Option<CatFile>), CliError> {
    let observed = match observed {
        Some(state) => state,
        None => refs::read_state_with_mapping(git.git_dir(), cfg, git, Some(mapping))?,
    };
    let mut report = ExportReport {
        observed,
        updates: Vec::new(),
        peeled_targets: BTreeMap::new(),
        head: None,
        head_commit: None,
        commits: Vec::new(),
        warnings: Vec::new(),
        verified_stats: None,
    };
    let active_wc = repo.workspace_working_copy(view)?;
    let wc: Change = load_from(batch, active_wc)?;
    let cached_trees: Option<CachedTrees> =
        snapshot_tree.map(|snapshot| snapshot.cached_trees.clone());
    let tree_cache = match cached_trees {
        Some(cached) => TreeCache::with_cached_trees(batch, cached),
        None => TreeCache::new(batch),
    };
    let mut tree_summary_cache = TreeSummaryCache::load(repo);
    let mut budget_cache = TreeBudgetCache::new();
    tree_summary_cache.seed_git_budget_cache(&mut budget_cache);
    let mut attrs_loader = AttributesLoader::new(repo, cfg);
    tree_summary_cache.seed_attrs_loader(&mut attrs_loader);
    if let Some(snapshot) = snapshot_tree {
        for (tree_id, summary) in &snapshot.attr_summaries {
            attrs_loader.seed_ord_tree_summary(
                tree_id.clone(),
                summary.stats,
                summary.attr_files.clone(),
            );
        }
    }
    let mut exporter = Exporter {
        objects: Objects {
            repo,
            store: batch,
            tree_cache,
            git,
            cfg,
            writer: LooseWriter::new(git.common_dir().join("objects"), cfg.object_format),
            reader: None,
            checker: None,
            verified_types: HashMap::new(),
        },
        attrs_loader,
        budget_cache,
        scratch: AttributeScratch::new(repo, cfg),
        filter_state: FilterState::load(repo),
        driver_fingerprints: convert::compute_driver_fingerprints(repo.root(), cfg),
        idx,
        signer,
        mapping,
        resolved: HashMap::new(),
        written: HashMap::new(),
        commits: Vec::new(),
        warnings: Vec::new(),
        verified_stats_by_commit: HashMap::new(),
    };
    let working_copies: HashSet<&ObjectId> = view.all_working_copies().map(|(_, id)| id).collect();
    for revision in &wc.parents {
        exporter.resolve(revision, &working_copies)?;
    }
    let mut deferred_unchanged = Vec::new();
    for (ref_name, revision) in view
        .branches()
        .iter()
        .map(|(branch, revision)| (ref_for_branch(branch), revision))
        .chain(
            view.tags()
                .iter()
                .map(|(tag, revision)| (ref_for_tag(tag), revision)),
        )
    {
        if !working_copies.contains(revision)
            && let Some(git) = mapping.git_for_revision(revision)
            && git.format() == cfg.object_format
            && report.observed.refs.get(&ref_name) == Some(git)
        {
            deferred_unchanged.push((revision, git));
        } else {
            exporter.resolve(revision, &working_copies)?;
        }
    }
    for (revision, git) in deferred_unchanged {
        exporter
            .resolved
            .entry(revision.clone())
            .or_insert_with(|| Ok(git.clone()));
    }
    let mut tag_git_oids: BTreeMap<Vec<u8>, GitId> = BTreeMap::new();
    let mut tag_oid_cache = if view.tag_objects().is_empty() {
        None
    } else {
        Some(TagOidCache::load(repo))
    };
    if let Some(tag_oid_cache) = tag_oid_cache.as_mut() {
        let mut needs_load: Vec<(&[u8], &ObjectId, Vec<u8>, &GitId)> = Vec::new();
        for (tag_name, tag_obj_id) in view.tag_objects() {
            let Some(target_rev) = view.tag(tag_name) else {
                continue;
            };
            if working_copies.contains(target_rev) {
                continue;
            }
            let Ok(commit_git_id) = planned(&exporter.resolved, target_rev)? else {
                continue;
            };
            let ref_name = ref_for_tag(tag_name);
            if let Some(cached) = tag_oid_cache.get(tag_obj_id, cfg.object_format)
                && cached.has_git_tag_body
                && cached.raw_target_commit.as_ref() == Some(commit_git_id)
                && let Some(raw_tag_git_id) = cached.raw_tag_git_id.as_ref()
                && report.observed.raw_tag_oids.get(&ref_name) == Some(raw_tag_git_id)
            {
                tag_git_oids.insert(ref_name, raw_tag_git_id.clone());
                continue;
            }
            needs_load.push((tag_name.as_slice(), tag_obj_id, ref_name, commit_git_id));
        }
        if !needs_load.is_empty() {
            let mut seen_ids: HashSet<&ObjectId> = HashSet::with_capacity(needs_load.len());
            let mut unique_ids: Vec<&ObjectId> = Vec::with_capacity(needs_load.len());
            for &(_, tag_obj_id, _, _) in &needs_load {
                if seen_ids.insert(tag_obj_id) {
                    unique_ids.push(tag_obj_id);
                }
            }
            #[cfg(debug_assertions)]
            super::super::tag_oid_cache::record_export_tag_batch_read(unique_ids.len());
            let blobs = batch.get_batch(&unique_ids)?;
            let mut loaded_tags: HashMap<&ObjectId, Tag> = HashMap::with_capacity(unique_ids.len());
            for (tag_obj_id, bytes) in unique_ids.into_iter().zip(blobs) {
                let tag_obj = Tag::decode(&bytes).map_err(KernelError::from)?;
                loaded_tags.insert(tag_obj_id, tag_obj);
            }
            for (tag_name, tag_obj_id, ref_name, commit_git_id) in needs_load {
                let Some(tag_obj) = loaded_tags.get(tag_obj_id) else {
                    return Err(CliError::GitData("missing loaded Tag object during export"));
                };
                if let Some(body) = tag_obj.git_tag_body.as_deref() {
                    let parsed_target = git_tag::parse_git_tag_body(cfg.object_format, body)
                        .ok()
                        .map(|parsed| parsed.object);
                    let raw_tag_git_id = pqvcs_kernel::git::git_object_id(
                        cfg.object_format,
                        GitObjectType::Tag,
                        body,
                    );
                    tag_oid_cache.insert(
                        tag_obj_id.clone(),
                        cfg.object_format,
                        TagOidEntry {
                            has_git_tag_body: true,
                            raw_tag_git_id: Some(raw_tag_git_id.clone()),
                            raw_target_commit: parsed_target.clone(),
                        },
                    );
                    if parsed_target.as_ref() == Some(commit_git_id) {
                        if report.observed.raw_tag_oids.get(&ref_name) != Some(&raw_tag_git_id) {
                            exporter.objects.writer.write(GitObjectType::Tag, body)?;
                        }
                        tag_git_oids.insert(ref_name, raw_tag_git_id);
                        continue;
                    }
                } else {
                    tag_oid_cache.insert(
                        tag_obj_id.clone(),
                        cfg.object_format,
                        TagOidEntry {
                            has_git_tag_body: false,
                            raw_tag_git_id: None,
                            raw_target_commit: None,
                        },
                    );
                }
                let raw_body = git_tag::build_unsigned_git_tag_body(
                    commit_git_id,
                    tag_name,
                    &tag_obj.tagger,
                    tag_obj.time,
                    &tag_obj.message,
                );
                let tag_git_id = pqvcs_kernel::git::git_object_id(
                    cfg.object_format,
                    GitObjectType::Tag,
                    &raw_body,
                );
                if report.observed.raw_tag_oids.get(&ref_name) != Some(&tag_git_id) {
                    exporter
                        .objects
                        .writer
                        .write(GitObjectType::Tag, &raw_body)?;
                }
                tag_git_oids.insert(ref_name, tag_git_id);
            }
        }
    }
    plan_refs_with_tags(
        repo,
        idx,
        mapping,
        cfg,
        view,
        wc.parents.first(),
        &exporter.resolved,
        &tag_git_oids,
        desired_head,
        &mut report,
    )?;
    for revision in wc.parents.iter().skip(1) {
        if let Err(reason) = planned(&exporter.resolved, revision)? {
            report.warnings.push(format!(
                "could not export working-copy parent {}: {reason}; restore the missing objects, then run 'ord git sync'",
                hex::encode(revision.digest())
            ));
        }
    }
    exporter.filter_state.save_best_effort(repo);
    tree_summary_cache.merge_git_budget_cache(&exporter.budget_cache);
    tree_summary_cache.merge_attrs_loader(&exporter.attrs_loader);
    tree_summary_cache.save_best_effort(repo);
    if let Some(tag_oid_cache) = tag_oid_cache.as_mut() {
        tag_oid_cache.save_best_effort(repo);
    }
    report
        .warnings
        .extend(std::mem::take(&mut exporter.warnings));
    report.commits = std::mem::take(&mut exporter.commits);
    if let Some(head_commit) = &report.head_commit
        && let Some(entries) = exporter.verified_stats_by_commit.remove(head_commit)
    {
        report.verified_stats = Some(ExportStatHints {
            commit: head_commit.clone(),
            entries,
        });
    }
    Ok((report, exporter.objects.writer, exporter.objects.reader))
}

/// Flushes an `FsStoreBatch` and a `LooseWriter` together, coalescing their
/// `syncfs(2)` barrier on Linux when `.ord` and `.git` reside on the same
/// filesystem mount.
pub(crate) fn flush_export_batch_and_writer(
    repo: &Repo,
    git: &Git,
    batch: pqvcs_kernel_store::FsStoreBatch,
    writer: LooseWriter,
) -> Result<(), CliError> {
    let _ =
        flush_export_batch_and_writer_with_hook(repo, git, batch, Some(writer), false, || Ok(()))?;
    Ok(())
}

/// Like [`flush_export_batch_and_writer`], optionally running `publish_hook`
/// (such as renaming a pre-staged `.ord/git/export-pending` temporary file and
/// flushing `.ord/git`) after Phase 2 `syncfs(2)` on Linux same-mount
/// repositories.
///
/// On Linux same-mount repositories, runs a two-barrier sequence:
/// 1. Phase 1 `syncfs(2)` persists all staged Ordinality and Git loose object
///    payloads (plus any pre-staged marker temp payload) before any rename.
/// 2. Publishes staged Ordinality and Git loose objects into their shard dirs.
/// 3. Phase 2 `syncfs(2)` persists loose object directory entries and created
///    parent directories before running `publish_hook`.
///
/// Returns `Ok(true)` if the Linux same-mount `syncfs(2)` barriers succeeded
/// (and `publish_hook`, if enabled, ran afterward), or `Ok(false)` if the
/// non-Linux, cross-mount, or `ENOSYS`/`EPERM` targeted path ran (in which
/// case `publish_hook` was not run and the caller must write/flush its marker
/// with full durability).
pub(crate) fn flush_export_batch_and_writer_with_hook<F>(
    repo: &Repo,
    git: &Git,
    batch: pqvcs_kernel_store::FsStoreBatch,
    writer: Option<LooseWriter>,
    has_hook: bool,
    publish_hook: F,
) -> Result<bool, CliError>
where
    F: FnOnce() -> Result<(), CliError>,
{
    #[cfg(target_os = "linux")]
    {
        if super::super::sync::same_filesystem(repo.dir(), git.common_dir())
            && (!has_hook || super::super::sync::same_filesystem(repo.dir(), repo.workspace_dir()))
        {
            let has_git_objects = writer.as_ref().is_some_and(LooseWriter::has_pending_work);
            let mut git_objects_published = false;
            let used_syncfs = batch.finish_two_phase_with_same_mount_publish(
                has_git_objects,
                || {
                    if let Some(writer) = &writer
                        && has_git_objects
                    {
                        writer.publish_without_sync()?;
                        git_objects_published = true;
                    }
                    Ok::<_, CliError>(())
                },
                has_hook,
                publish_hook,
            )?;
            if let Some(writer) = writer {
                if used_syncfs {
                    writer.mark_published_durable();
                } else if git_objects_published {
                    writer.sync_published_fallback()?;
                } else {
                    writer.flush()?;
                }
            }
            return Ok(used_syncfs);
        }
    }
    let _ = (repo, git, has_hook, publish_hook);
    if let Some(writer) = writer {
        writer.flush()?;
    }
    batch.finish()?;
    Ok(false)
}
